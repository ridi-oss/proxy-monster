# Auth model — OIDC authentication + JIT provisioning (SCIM optional); roles resolved locally

The peer of [`authz-model.md`](./authz-model.md): this owns _who you are_
(authentication) and the directory (provisioning); authz owns _what you may do_.
Session lifetime — the two clocks, IdP revalidation, and displacement — is
[`session-lifetime.md`](./session-lifetime.md).

## Decision (TL;DR)

Three pillars, cleanly split, with the ownership line between the IdP and the
deployment as the spine:

- Authenticate (who) — OIDC. Web = authorization-code (confidential client,
  `id_token`-validated); CLI/daemon = control-plane-brokered
  device-authorization (the RFC 8628 device-code shape). Output: a verified
  principal, nothing more. Provider-agnostic — standard OAuth2/OIDC with
  endpoints resolved from discovery
  (`${issuer}/.well-known/openid-configuration`). Okta is the reference/tested
  IdP (and SCIM client when SCIM is enabled), but any OIDC provider (Azure AD,
  Google, Auth0, Keycloak) works.
- Provision (directory) — JIT-on-login is the default, always-on path: the first
  OIDC login provisions the user and maps the login's `groups` claim into the
  local identity tables, so nobody is role-less. SCIM 2.0 is an opt-in add-on,
  off by default — its routes return `501` until `PM_SCIM_TOKEN` is set; once
  enabled the IdP pushes users / groups / memberships and becomes authoritative
  for the directory and deprovisioning.
- Resolve (roles) — local. `RoleResolver.resolve` reads _local_ identity
  (`principal_role` ∪ group membership ∪ active JIT grants) → roles → Cedar.
  group→role is the deployment's `group_role` map (admin-configured); the IdP
  never mints roles.

The IdP owns authentication and group membership. The deployment owns group→role
and policy. Login proves identity; JIT/SCIM fills the local directory; authz
reads only the local directory. A compromised IdP group grants exactly what the
deployment mapped it to — no more.

## Web login — OIDC authorization-code (confidential client)

Endpoints (authorize / token / userinfo / jwks / device) are resolved from OIDC
discovery (`OidcDiscovery.kt`), so the flow is provider-agnostic:

```
/auth/oidc/login    → mint state + nonce (+ PKCE code_verifier) in short-lived signed cookies
                      → 302 to the IdP /authorize
                      (scope: openid profile email groups; response_type=code;
                       code_challenge + code_challenge_method=S256 when discovery advertises S256)
/auth/oidc/callback → verify state → exchange code (+ client_secret, + code_verifier if one was
                      issued) at the IdP /token
                      → VALIDATE id_token (IdTokenValidator): JWKS signature, iss, aud, exp, AND nonce
                      → principal = email ?? sub
                      → JIT-provision the app_user (+ map groups claim → local groups,
                        + store the PM_OIDC_USER_ATTRIBUTES claims)
                      → set signed-cookie session { principal }
```

- The security floor is `id_token` validation with `nonce` plus `state` (CSRF)
  on the confidential client. PKCE is OAuth-2.1 defense-in-depth on top of that
  (it guards a `client_secret` leak); `nonce`, not the challenge, is what
  defeats authorization-code injection here.
- PKCE is negotiated, not assumed: a challenge is sent only when the discovery
  document advertises `S256` in `code_challenge_methods_supported`. Sending it
  unconditionally would break an IdP that rejects unknown authorize parameters,
  and omitting it entirely locks out providers configured to require PKCE —
  Okta's "Require PKCE as additional verification" answers `invalid_request`
  before it ever renders a login form. `plain` is never sent.
- The `groups` claim feeds JIT provisioning (local group membership), _not_
  roles. Roles come from `RoleResolver` over the local directory, never from the
  token.

### User attributes

`PM_OIDC_USER_ATTRIBUTES` copies named id_token claims onto the Cedar `User`
entity, as optional attributes of the same name. Types are `String`, `Long`,
`Bool`, `Set<String>`, and `User` (a principal name, compared as an entity):

```
PM_OIDC_USER_ATTRIBUTES=manager:User,department:String
```

Route each approval to the requester's manager, with no per-team policy.
`task.read` lets the manager open the request from their inbox:

```cedar
permit (principal, action in [Action::"task.approve", Action::"task.read"], resource is Request)
when { resource.requester has manager && resource.requester.manager == principal };
```

- Values are stored on `app_user.attributes` at every login and daemon refresh.
  A claim that is absent or of the wrong type removes the attribute. A change in
  the IdP takes effect at the user's next login.
- A `User` value must use the same form as the principal (`email`, else `sub`).
  In Okta, add an app token claim `manager` = `user.profile.managerId` when
  `managerId` holds the manager's email.
- Cedar types `has <undeclared>` as false. A policy that reads an attribute
  removed from the list stops matching instead of failing to load, and `/health`
  lists it.
- A run under a task's frozen `execute_as` roles carries neither groups nor
  attributes.

## CLI / daemon login — web verification page

`pmon login` follows the familiar device-code flow: the browser authenticates
through the **same `/login` page** the console uses, then the user confirms the
short code on the **web console's `/device` page**. An existing console session
skips the login step. `pmon` is a thin client that only starts the flow and
polls; the IdP is reached in the browser via the ordinary auth-code flow, never
a device grant.

```
pmon:  POST /auth/device/start { ttlSeconds, scopes? }
cp:    → refuse an unknown scope (device.unknown_scope); no list means mcp:read + mcp:query
       → mint a PENDING login: an opaque handle (pmon polls it) + a short user_code (shown to the human)
       → return { verificationUri={origin}/device, verificationUriComplete={origin}/device?user_code=…, userCode, handle, interval }
pmon:  print the plain URL + the code (best-effort auto-open uses the complete URL, which prefills it),
       then POST /auth/device/poll { handle } every interval
user:  open /device (web)
web:   signed in already? → show the code field
       not signed in?     → /login?return_to=/device… → SSO or debug → back to /device
user:  confirm the prefilled code, or type the code from the terminal → Continue
web:   POST /auth/device/confirm { userCode }   → CP validates it's a live pending login, sets the verify cookie,
       and answers { scopes, elevatedTtlSeconds }
       scopes beyond mcp:read + mcp:query? → list each in plain words with its window → Approve
       → GET /auth/device/authorize?user_code=…
cp:    approve the handle with the same live session that confirmed the code → 302 /device/success
       extra scopes? → stamp elevated_until = now + PM_ELEVATED_SCOPE_TTL
       session missing or replaced? → back to /device to authenticate and confirm again
       → /auth/device/poll: 202 while PENDING; once approved, mint a wire SESSION token (one-time claim per handle)
         and copy the scopes + elevated_until onto the daemon session
pmon:  store the wire token; open the loopback brokers (one per datasource) immediately
```

- **The IdP does the SSO authentication.** Signing in sends the user's **real
  browser** through the ordinary auth-code flow, so their normal auth just works
  — **YubiKey, passkeys, 1Password, MFA** — and `pmon` never handles
  credentials. It reuses the **same web OIDC (confidential) client**; no
  separate CLI app and no device-authorization grant (the IdP's device-grant
  support is irrelevant).
- **One login page.** The device flow does not carry its own sign-in UI: it
  reuses `/login` (SSO, plus the debug affordance where `PM_AUTH_DEBUG` allows
  it) with a `return_to` back to `/device`, so there is exactly one place login
  can happen and `pmon` carries no dev-only code.
- **An existing console session is reused, not disturbed.** If the browser
  already has a console session, the approval uses it directly — no re-prompt,
  and nothing displaces or ends that session.
- **Remote-safe by design.** The pmon↔CP flow uses no redirect URI, and `pmon`
  is commonly driven on a different host than the user's browser, so it **always
  prints the verification URL + code**. Auto-open is a best-effort convenience
  for a local run: it opens the _complete_ URL (code prefilled), while the
  printed URL is the plain one, so a hand-opened link makes the user type the
  code — the step that ties the code they approve to the terminal in front of
  them.
- **Confirm-before-approve.** Confirmation requires a live web session and sets
  a signed cookie bound to both that session and the code. A direct
  `/auth/device/authorize` link cannot approve a code the victim never
  confirmed, and a replaced session must authenticate and confirm again. The
  residual (a victim who confirms someone else's code anyway) is tracked in
  `docs/backlog.md`.
- **Scopes are consented in the browser.** `pmon login --scopes` only asks; the
  `/device` page shows every scope beyond `mcp:read` and `mcp:query`, and only
  the human's approval grants them, for `PM_ELEVATED_SCOPE_TTL` from that
  approval. The daemon session uses them to mint MCP tokens
  ([mcp-access-control.md](./mcp-access-control.md#pmon-session-exchange)).
- **Session renewal (decided).** A login opens a **session window**
  (`PM_SESSION_WINDOW`, default 2h). _Within_ it the daemon **silently
  re-mints** its wire SESSION token — **no re-prompt**. _After_ it, renewal is
  refused and the daemon **re-runs device-auth** (re-prompt), `aws sso`-style.
- **Liveness — timer-driven revalidation (decided).** A single background timer
  is the **sole** revalidator; requests never trigger a revalidation (a decision
  _or_ a renewal serves on the cached liveness status only). Each interval
  (`PM_IDP_RECHECK_INTERVAL`, default 5 min) the sweep re-checks every live web
  and daemon session whose `last_idp_check_at` is stale by running **that
  session's own** stored refresh token through a refresh grant and re-validating
  the returned `id_token` (signature + iss/aud/exp). Each session's own refresh
  decides only **that** session's fate — never the principal's other
  credentials:
  - A **definitive** `invalid_grant` retires just that row: a **web** row is
    ended `IDP_REJECTED`; a **daemon** row has only its own renewal window
    closed. Wire tokens, JIT grants, and sibling sessions are untouched (each is
    probed by its own refresh next pass).
  - A successful refresh whose freshly-synced groups resolve the principal to
    **zero effective roles** ends the principal's **web** rows (`GROUP_REVOKED`)
    — web endpoints have no per-request fail-close — while daemon rows stay open
    and fail closed per query.
  - A **transient** IdP error (`invalid_client`, 5xx, network) keeps the
    last-known-good and leaves the check timestamp untouched, so it retries next
    pass (a brief IdP outage never drops live sessions). Principal-wide teardown
    is **not** the sweep's job — that lives on the authoritative SCIM /
    local-admin deprovision path (§ SCIM), which revokes wire tokens, JIT
    grants, daemon windows, and web rows together. Bounded staleness = the
    interval; the session window is the hard cap.

## CI OIDC token exchange

A CI job (GitHub Actions, or any CI that issues OIDC tokens) exchanges its OIDC
JWT for a control-plane bearer token at `POST /api/workload/token` with body
`{"token": "<JWT>"}`.

- **Trusted issuers.** `PM_CI_OIDC_ISSUERS=<name>=<issuerUrl>,…`, e.g.
  `github=https://token.actions.githubusercontent.com`. `name` is `[a-z0-9-]`,
  unique; the issuer URL must be HTTPS unless `PM_AUTH_DEBUG` is on. Unset or
  empty turns the endpoint off (404 `workload.not_configured`).
  `PM_CI_OIDC_CA_FILE` adds PEM CA certificates trusted for the issuers.
- **Audience.** `PM_CI_OIDC_AUDIENCE`, one value for every issuer since it names
  this control plane. It defaults to the public origin of `PM_MCP_RESOURCE`,
  e.g. `https://pm.example.com`.
- **Checks.** `iss` must be a configured issuer; the RS256 signature verifies
  against that issuer's JWKS (from its discovery document); `aud` contains the
  configured audience; `exp`, `nbf`, and `iat` hold within 60s of skew; `sub` is
  present. An untrusted issuer answers 401 `workload.issuer_not_trusted`; any
  other failure answers 401 `common.invalid_token`.
- **Result.** A `WORKLOAD` token (`pmw_`, 15 minutes). Only the
  `requireWorkload` gate accepts it; it never passes the wire handshake, the
  per-query `Decide`, or the datasource bearer path. A token whose issuer is
  removed from `PM_CI_OIDC_ISSUERS` stops working.
- **Audit.** `auth.workload.exchange` on the `workload` channel: SUCCESS names
  `workload:<name>` with the kept claims; FAILURE is unattributed (`unknown`).
- **Principal.** `Workload::"<name>"` with `issuer` (the issuer URL) and the
  token's `repository`, `repository_id`, `ref`, `base_ref`, `workflow_ref`,
  `event_name`, and `actor` claims as optional attributes; other claims are
  dropped. A Workload is a principal only for `task.request`.

## Personal access tokens

A PAT (`pmp_`, `proxy_token` kind `PAT`) is a long-lived token a person
generates in the console for an agent to call `/mcp` with. It carries MCP
scopes, from those `PM_PAT_SCOPES` allows; with that empty, PATs are off. A PAT
is not a wire credential.

- **Mint.** `POST /api/tokens` with
  `{"kind":"PAT","scopes":["mcp:read","mcp:query"]}`, under Cedar `token.mint`
  on a `Token` of kind `PAT` owned by the caller. `scopes` is required, and each
  one must be in `PM_PAT_SCOPES`. The lifetime is at most `PM_PAT_MAX_TTL`
  (default 30 days). The secret is returned once and stored as a SHA-256 hash.
- **Use.** `/mcp` accepts only MCP access tokens, so `cp-go` exchanges a PAT
  sent as a bearer for a short-lived one and forwards the request with it. The
  access token carries the PAT's scopes that the server still allows, so
  narrowing `PM_PAT_SCOPES` narrows existing PATs. It is tied to the PAT: it
  never outlives it and never leaves the server. An unknown, expired, or revoked
  PAT, or one whose owner is deactivated, answers 401; a PAT left with no
  allowed MCP scope answers 403.
- **Network binding.** With `PM_PAT_TAILNET_OWNER=true`, the requester address
  must belong to an untagged tailnet device whose user is the PAT's principal,
  or the request answers 403. A PAT works only over `cp-go`'s own tailnet
  listener, the one whose requester address Tailscale attests; the public port
  refuses PATs.
- **Revocation.** Revoking a PAT revokes its access tokens in the same
  transaction. Deprovisioning (SCIM or local admin) revokes it with the
  principal's other tokens; the IdP liveness sweep does not, since a PAT belongs
  to no session. The exchange records a consent for the client `pat`; revoking
  that consent does not revoke the PAT.
- **Audit.** `auth.token.mint` at creation and `auth.token.pat_mcp_access` when
  an access token is minted from one.

## SCIM 2.0 provisioning — IdP → local directory (opt-in)

SCIM is off by default. Until `PM_SCIM_TOKEN` is configured every SCIM route
returns `501` (`SCIM provisioning is not configured`), so a deployment that
never sets the token has no provisioning surface at all — JIT-on-login covers
the directory on its own. Setting the token turns SCIM on.

- Endpoints: `/api/scim/v2/Users`, `/api/scim/v2/Groups`
  (GET/POST/PUT/PATCH/DELETE) + `ServiceProviderConfig` / `ResourceTypes` /
  `Schemas` (`Scim.kt`). PATCH handles only the core provisioning subset — user
  `active` replace (deactivate) and group `members` add/remove — not a full SCIM
  filter-path engine. That subset is small and near-identical across IdPs, so it
  is cheap and portable; anything outside it is rejected with a SCIM `400`.
- Auth: a long-lived SCIM bearer token (`PM_SCIM_TOKEN`, also configured in the
  IdP), constant-time compared, and rejected over plaintext. Separate from the
  always-expiring wire tokens. The TLS check (`resolveScimTls`) accepts a direct
  HTTPS connection, or an `X-Forwarded-Proto: https` from a socket peer listed
  in `PM_TRUSTED_PROXIES` — never a header a direct caller asserts about itself.
  A listed edge must overwrite that header from its own view of the connection;
  one that relays a client's value would let a plaintext request pass the gate
  ([`authz-context.md`](./authz-context.md#requester_ip--attestation)).
- Mapping: SCIM `User` → `app_user` (`source=SCIM`, `external_id`, `active`);
  SCIM `Group` → `app_group` (`source=SCIM`, `external_id`) + members →
  `group_member`. `active=false` → soft deprovision.
- Roles are not provisioned — the deployment's `group_role` map (admin UI) maps
  (SCIM or local) groups → roles; `RoleResolver` resolves. The IdP supplies
  membership only.
- SCIM vs JIT: SCIM is authoritative for the directory and deprovisioning.
  JIT-on-login provisions a user and their claimed groups when SCIM has not yet
  (or is not deployed). A `source=SCIM` user is never clobbered by JIT; a JIT
  (`source=OIDC`) user is reconciled to `SCIM` when the IdP later manages it via
  SCIM.

## Token & session model

- Web session: a signed cookie `pm_session` (HMAC via `PM_SESSION_SECRET`)
  carries an opaque tracker id that resolves to a server-side
  `principal_session` row. Lifetime policy — two clocks, displacement,
  device-bind — is [`session-lifetime.md`](./session-lifetime.md). A refresh
  token is encrypted at rest only when OIDC grants `offline_access` and
  `PM_RESULT_KEY` is set.
- Wire tokens (`proxy_token`): SHA-256-hashed, always expiring, `SESSION`
  (daemon) / `USER` (paste). Minted from a web session or from device-auth. The
  proxy validates → principal.
- [Personal access tokens](#personal-access-tokens) share the table, kind `PAT`,
  and authenticate `/mcp` only.
- No roles in tokens/sessions for authz — `RoleResolver` resolves server-side.
  The `roles` field on a session/token is ignored by the decision path.

## Data model

- **Identity tables:** `app_user` and `app_group` are the provisioned entities —
  each carries `source` (`LOCAL` | `OIDC` | `SCIM` | `SYSTEM`) and
  `external_id`, so a row's origin decides who may edit it. `group_member`,
  `group_role`, and `principal_role` are the mappings between them and hold no
  provisioning columns of their own.
- **Sessions:** `principal_session` unifies `WEB` and `DAEMON` rows.
  `absolute_expires_at` is the hard cap; daemon-only
  `handle`/`ttl_seconds`/`renewal_token_hash` stay nullable for web rows, while
  explicit web logout records `ended_at`/`ended_reason`. Device-auth poll state
  remains in short-lived `device_login` rows.
- **Config:** generic OIDC — `PM_OIDC_ISSUER` / `CLIENT_ID` / `CLIENT_SECRET` /
  `REDIRECT_URI` / `SCOPES` (today's Okta-named `PM_OKTA_*`), endpoints from
  discovery — the browser auth-code flow reuses this one confidential client (no
  device grant, no separate CLI client) + `PM_SCIM_TOKEN` +
  `PM_WEB_SESSION_ABSOLUTE`.

## Security invariants

- Fail-closed: unauthenticated → no session/token; an unknown/deprovisioned
  principal → zero roles (`RoleResolver` invents nothing).
- `PM_AUTH_DEBUG` MUST be off in production — it is a full authentication bypass
  (`/auth/debug` sets any principal) and defaults on for dev. The server refuses
  to start with it on unless a dev marker is set, and warns loudly.
- `id_token` fully validated (JWKS sig + `iss`/`aud`/`exp` + `nonce`); `state`
  on every auth-code flow; `state`/`nonce`/`code_verifier` are one-time.
- All wire credentials expire — no permanent tokens. The only standing secrets
  are `client_secret` and `PM_SCIM_TOKEN`, env-provided, never in the DB or
  logs; a server-held refresh token is encrypted at rest.
- The IdP cannot mint roles — only group membership; group→role is local admin
  config.
- Deprovisioning propagates two ways: (push) SCIM `active=false` / group removal
  → `RoleResolver` returns nothing next decision + revoke that principal's
  active wire tokens, PATs, and JIT grants; (pull) the daemon's in-window IdP
  liveness check cuts a live CLI session mid-window even without a SCIM push.
  Neither waits for expiry.
- SCIM endpoint: bearer-token auth, constant-time compare, TLS-only; reject over
  plaintext.

## Open questions

None blocking — the design is complete. Residual choices are implementation
details noted inline (the IdP-liveness call: refresh-grant vs userinfo; the
exact SCIM PATCH subset + SCIM error bodies).
