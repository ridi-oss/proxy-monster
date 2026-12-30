package tokens_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ridi-oss/proxy-monster/cpgo/front"
	"github.com/ridi-oss/proxy-monster/cpgo/internal/dbtest"
	"github.com/ridi-oss/proxy-monster/cpgo/internal/routetest"
	"github.com/ridi-oss/proxy-monster/cpgo/routes/tokens"
	"github.com/ridi-oss/proxy-monster/cpgo/session"
)

func patSettings() *session.Settings {
	s := dbtest.Settings()
	s.PATScopes, s.PATMaxTTL = []string{"mcp:query", "mcp:read"}, 7200
	return &s
}

var carolMayManageTokens = map[string]bool{
	"carol@example.com token.mint Token:carol@example.com":   true,
	"carol@example.com token.list Token:carol@example.com":   true,
	"carol@example.com token.revoke Token:carol@example.com": true,
}

type issuedPAT struct {
	Token     string   `json:"token"`
	ID        int64    `json:"id"`
	Kind      string   `json:"kind"`
	Name      string   `json:"name"`
	ExpiresAt string   `json:"expiresAt"`
	Scopes    []string `json:"scopes"`
}

func mintPAT(t *testing.T, e *routetest.Env, c []*http.Cookie, body string) issuedPAT {
	t.Helper()
	status, resp := e.Do(t, http.MethodPost, "/api/tokens", body, c)
	var out issuedPAT
	if status != http.StatusCreated || json.Unmarshal([]byte(resp), &out) != nil {
		t.Fatalf("mint %s: %d %s", body, status, resp)
	}
	return out
}

// insertPAT stores a PAT for principal with scope, bypassing the mint route, and returns its id and secret.
func insertPAT(t *testing.T, e *routetest.Env, principal, scope string, ttl time.Duration) (int64, string) {
	t.Helper()
	secret, hash := tokens.NewSecret("pmp_")
	var id int64
	if err := e.St.Pool.QueryRow(context.Background(), `INSERT INTO proxy_token (token_hash, kind, principal, scope, expires_at)
		VALUES ($1, 'PAT', $2, $3, now() + $4::bigint * interval '1 millisecond') RETURNING id`,
		hash, principal, scope, ttl.Milliseconds()).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id, secret
}

func TestPATMint(t *testing.T) {
	off := routetest.Setup(t)
	carol := off.St.WebSession(t, "carol@example.com", "k-carol", "dev-1")
	off.Authz.Allow = carolMayManageTokens
	if status, body := off.Do(t, http.MethodPost, "/api/tokens", `{"kind":"PAT","scopes":["mcp:read"]}`, carol); status != http.StatusForbidden ||
		body != `{"code":"token.pat_disabled","params":{}}` {
		t.Fatalf("PATs off: %d %s", status, body)
	}
	if status, body := off.Do(t, http.MethodGet, "/api/tokens/settings", "", carol); status != http.StatusOK ||
		body != `{"pat":{"scopes":[],"maxTtlSeconds":0,"tailnetOwner":false}}` {
		t.Fatalf("settings with PATs off: %d %s", status, body)
	}

	e := routetest.SetupConfig(t, routetest.Config{Settings: patSettings()})
	ctx := context.Background()
	carol = e.St.WebSession(t, "carol@example.com", "k-carol", "dev-1")
	if status, _ := e.Do(t, http.MethodGet, "/api/tokens/settings", "", nil); status != http.StatusUnauthorized {
		t.Fatalf("settings without a session: %d", status)
	}
	if status, body := e.Do(t, http.MethodGet, "/api/tokens/settings", "", carol); status != http.StatusOK ||
		body != `{"pat":{"scopes":["mcp:query","mcp:read"],"maxTtlSeconds":7200,"tailnetOwner":false}}` {
		t.Fatalf("settings: %d %s", status, body)
	}
	if status, body := e.Do(t, http.MethodPost, "/api/tokens", `{"kind":"PAT","scopes":["mcp:read"]}`, carol); status != http.StatusForbidden ||
		body != `{"code":"common.forbidden","params":{"detail":"no permit for token.mint"}}` {
		t.Fatalf("PAT without a permit: %d %s", status, body)
	}
	if r := e.Authz.Resources[len(e.Authz.Resources)-1]; r.Type != "Token" || r.Principal != "carol@example.com" || r.Kind != "PAT" {
		t.Fatalf("asked Cedar about %+v", r)
	}
	e.Authz.Allow = carolMayManageTokens
	for _, tc := range []struct{ body, want string }{
		{`{"kind":"PAT"}`, `400 {"code":"token.pat_scopes_required","params":{}}`},
		{`{"kind":"PAT","scopes":[]}`, `400 {"code":"token.pat_scopes_required","params":{}}`},
		{`{"kind":"PAT","scopes":["mcp:read","mcp:tokens"]}`, `400 {"code":"token.pat_scope_not_allowed","params":{"scope":"mcp:tokens"}}`},
		{`{"kind":"PAT","scopes":["wire"]}`, `400 {"code":"token.pat_scope_not_allowed","params":{"scope":"wire"}}`},
		{`{"kind":"SESSION"}`, `400 {"code":"common.invalid_value","params":{"field":"kind"}}`},
	} {
		if status, body := e.Do(t, http.MethodPost, "/api/tokens", tc.body, carol); fmt.Sprintf("%d %s", status, body) != tc.want {
			t.Errorf("%s: %d %s, want %s", tc.body, status, body, tc.want)
		}
	}

	pat := mintPAT(t, e, carol, `{"kind":"PAT","name":"agent","scopes":["mcp:read","mcp:query","mcp:read"]}`)
	if !strings.HasPrefix(pat.Token, "pmp_") || pat.Kind != "PAT" || pat.Name != "agent" || strings.Join(pat.Scopes, ",") != "mcp:query,mcp:read" {
		t.Fatalf("issued %+v", pat)
	}
	stored := func(id int64) (string, time.Duration) {
		t.Helper()
		var row string
		var created, expires time.Time
		if err := e.St.Pool.QueryRow(ctx, `SELECT kind || '|' || principal || '|' || roles::text || '|' || scope,
			created_at, expires_at FROM proxy_token WHERE id = $1`, id).Scan(&row, &created, &expires); err != nil {
			t.Fatal(err)
		}
		return row, expires.Sub(created).Round(time.Second)
	}
	if row, ttl := stored(pat.ID); row != "PAT|carol@example.com|[]|mcp:query mcp:read" || ttl != 2*time.Hour {
		t.Fatalf("stored %s, ttl %v", row, ttl)
	}
	minted := []int64{pat.ID}
	for _, tc := range []struct {
		ttl  int64
		want time.Duration
	}{{5, time.Minute}, {600, 10 * time.Minute}, {999999, 2 * time.Hour}} {
		p := mintPAT(t, e, carol, fmt.Sprintf(`{"kind":"PAT","scopes":["mcp:read"],"ttlSeconds":%d}`, tc.ttl))
		if _, ttl := stored(p.ID); ttl != tc.want {
			t.Errorf("ttlSeconds %d lasts %v, want %v", tc.ttl, ttl, tc.want)
		}
		minted = append(minted, p.ID)
	}
	user := mintPAT(t, e, carol, `{"kind":"USER"}`)
	if !strings.HasPrefix(user.Token, "pmk_") || user.Scopes != nil {
		t.Fatalf("USER token %+v", user)
	}

	_, listed := e.Do(t, http.MethodGet, "/api/tokens", "", carol)
	var rows []map[string]any
	if err := json.Unmarshal([]byte(listed), &rows); err != nil || len(rows) != 5 {
		t.Fatalf("listed %s", listed)
	}
	for _, r := range rows {
		if _, scopes := r["scopes"]; scopes != (r["kind"] == "PAT") {
			t.Errorf("listed %v", r)
		}
	}
	if !strings.Contains(listed, fmt.Sprintf(`{"id":%d,"kind":"PAT","principal":"carol@example.com","name":"agent","createdAt":`, pat.ID)) ||
		!strings.Contains(listed, `"scopes":["mcp:query","mcp:read"]}`) {
		t.Fatalf("listed %s", listed)
	}

	var want []string
	for _, id := range minted {
		want = append(want, fmt.Sprintf(`auth|carol@example.com|auth.token.mint|Token::"%d"|Minted PAT personal access token|127.0.0.1|console`, id))
	}
	want = append(want, fmt.Sprintf(`auth|carol@example.com|auth.token.mint|Token::"%d"|Minted USER wire token|127.0.0.1|wire`, user.ID))
	if got := routetest.AuditRows(t, e); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("audit rows:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	routetest.VerifyChain(t, e)

	e.Exec(t, `INSERT INTO app_user (principal, active) VALUES ('carol@example.com', false)`)
	if status, body := e.Do(t, http.MethodPost, "/api/tokens", `{"kind":"PAT","scopes":["mcp:read"]}`, carol); status != http.StatusForbidden ||
		body != `{"code":"auth.principal_deprovisioned","params":{}}` {
		t.Fatalf("deprovisioned PAT mint: %d %s", status, body)
	}
}

// The seeded policies let a person mint a PAT for themselves only.
func TestPATMintUnderCedar(t *testing.T) {
	e := routetest.SetupConfig(t, routetest.Config{Cedar: true, Settings: patSettings()})
	carol := e.St.WebSession(t, "carol@example.com", "k-carol", "dev-1")
	mintPAT(t, e, carol, `{"kind":"PAT","scopes":["mcp:read"]}`)
}

// mcp calls /mcp with secret as its bearer and returns the status, body and WWW-Authenticate header.
func mcp(t *testing.T, e *routetest.Env, path, secret string) (int, string, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, e.Srv.URL+path, strings.NewReader(`{}`))
	req.Header.Set("Authorization", "Bearer "+secret)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), resp.Header.Get("WWW-Authenticate")
}

func (s *swapCheck) forwarded(path, secret string) string {
	s.t.Helper()
	before := len(s.e.ForwardedAuth)
	if status, body, _ := mcp(s.t, s.e, path, secret); status != http.StatusTeapot || len(s.e.ForwardedAuth) != before+1 {
		s.t.Fatalf("%s: %d %s, not forwarded", path, status, body)
	}
	return strings.TrimPrefix(s.e.ForwardedAuth[before], "Bearer ")
}

func (s *swapCheck) refused(path, secret string, status int, want, header string) {
	s.t.Helper()
	before := len(s.e.ForwardedAuth)
	got, body, h := mcp(s.t, s.e, path, secret)
	if got != status || body != want || h != header || len(s.e.ForwardedAuth) != before {
		s.t.Fatalf("%s: %d %s %q, want %d %s %q", path, got, body, h, status, want, header)
	}
}

type swapCheck struct {
	t *testing.T
	e *routetest.Env
}

const (
	invalidPAT   = `{"code":"common.invalid_token","params":{"kind":"PAT"}}`
	invalidAuthn = `Bearer error="invalid_token"`
	notForMCP    = `{"code":"token.pat_not_for_mcp","params":{}}`
	notOwners    = `{"code":"token.pat_device_not_owned","params":{}}`
)

func TestPATMCPSwap(t *testing.T) {
	e := routetest.SetupConfig(t, routetest.Config{Settings: patSettings()})
	s := &swapCheck{t, e}
	ctx := context.Background()
	carol := e.St.WebSession(t, "carol@example.com", "k-carol", "dev-1")
	e.Authz.Allow = carolMayManageTokens
	pat := mintPAT(t, e, carol, `{"kind":"PAT","scopes":["mcp:query","mcp:read"]}`)

	access := s.forwarded("/mcp", pat.Token)
	if !strings.HasPrefix(access, "pma_") {
		t.Fatalf("forwarded %q", access)
	}
	var row string
	var accessID int64
	var expires time.Time
	if err := e.St.Pool.QueryRow(ctx, `SELECT t.id, t.principal || '|' || t.resource || '|' || t.client_id || '|' || t.scope || '|' || t.refresh_family || '|' ||
			coalesce(t.principal_session_id::text, '-') || '|' || c.client_id || '|' || c.scope, t.expires_at
		FROM proxy_token t JOIN oauth_consent c ON c.id = t.consent_id WHERE t.token_hash = $1 AND t.kind = 'MCP_ACCESS' AND t.revoked_at IS NULL`,
		session.TokenHash(access)).Scan(&accessID, &row, &expires); err != nil {
		t.Fatal(err)
	}
	if want := fmt.Sprintf("carol@example.com|http://127.0.0.1:8080/mcp|pat|mcp:query mcp:read|pat:%d|-|pat|mcp:query mcp:read", pat.ID); row != want {
		t.Fatalf("access token %s, want %s", row, want)
	}
	if left := time.Until(expires); left < 9*time.Minute || left > 11*time.Minute {
		t.Fatalf("access token lasts %v", left)
	}
	if n := e.Count(t, `SELECT count(*) FROM proxy_token WHERE id = $1 AND last_used_at IS NOT NULL`, pat.ID); n != 1 {
		t.Fatal("the swap left the PAT's last_used_at unset")
	}
	if again := s.forwarded("/mcp/", pat.Token); again != access {
		t.Fatalf("a second request got %q, not the cached %q", again, access)
	}
	if n := e.Count(t, `SELECT count(*) FROM proxy_token WHERE kind = 'MCP_ACCESS'`); n != 1 {
		t.Fatalf("%d access tokens for one PAT within its life", n)
	}

	for _, c := range []struct{ path, bearer string }{{"/mcpx", pat.Token}, {"/api/elsewhere", pat.Token}, {"/mcp", "pma_someone-elses"}} {
		if got := s.forwarded(c.path, c.bearer); got != c.bearer {
			t.Errorf("%s %s forwarded as %q", c.path, c.bearer, got)
		}
	}
	s.refused("/mcp", "pmp_unknown", http.StatusUnauthorized, invalidPAT, invalidAuthn)

	// A PAT ending within the access TTL caps its access token, and one with under 30s left is not reused.
	shortID, short := insertPAT(t, e, "carol@example.com", "mcp:read", 20*time.Second)
	first := s.forwarded("/mcp", short)
	var shortExpires, patExpires time.Time
	_ = e.St.Pool.QueryRow(ctx, `SELECT expires_at FROM proxy_token WHERE token_hash = $1`, session.TokenHash(first)).Scan(&shortExpires)
	_ = e.St.Pool.QueryRow(ctx, `SELECT expires_at FROM proxy_token WHERE id = $1`, shortID).Scan(&patExpires)
	if !shortExpires.Equal(patExpires) {
		t.Fatalf("access token expires %v, its PAT %v", shortExpires, patExpires)
	}
	if second := s.forwarded("/mcp", short); second == first {
		t.Fatal("reused an access token with under 30s left")
	}

	_, wireOnly := insertPAT(t, e, "carol@example.com", "wire", time.Hour)
	s.refused("/mcp", wireOnly, http.StatusForbidden, notForMCP, "")
	expiredID, expired := insertPAT(t, e, "carol@example.com", "mcp:read", time.Hour)
	s.forwarded("/mcp", expired)
	e.Exec(t, `UPDATE proxy_token SET expires_at = now() - interval '1 second' WHERE id = $1`, expiredID)
	s.refused("/mcp", expired, http.StatusUnauthorized, invalidPAT, invalidAuthn)

	if status, body := e.Do(t, http.MethodDelete, fmt.Sprintf("/api/tokens/%d", pat.ID), "", carol); status != http.StatusNoContent {
		t.Fatalf("revoke: %d %s", status, body)
	}
	if n := e.Count(t, `SELECT count(*) FROM proxy_token WHERE refresh_family = $1 AND revoked_at IS NULL`, tokens.PATFamily(pat.ID)); n != 0 {
		t.Fatalf("revoking the PAT left %d of its access tokens live", n)
	}
	if n := e.Count(t, `SELECT count(*) FROM proxy_token WHERE refresh_family = $1 AND revoked_at IS NULL`, tokens.PATFamily(shortID)); n == 0 {
		t.Fatal("revoking one PAT revoked another's access tokens")
	}
	s.refused("/mcp", pat.Token, http.StatusUnauthorized, invalidPAT, invalidAuthn)

	_, live := insertPAT(t, e, "carol@example.com", "mcp:read", time.Hour)
	s.forwarded("/mcp", live)
	e.Exec(t, `INSERT INTO app_user (principal, active) VALUES ('carol@example.com', false)`)
	s.refused("/mcp", live, http.StatusUnauthorized, invalidPAT, invalidAuthn)

	var want []string
	rows, err := e.St.Pool.Query(ctx, `SELECT t.id, substring(t.refresh_family FROM 5) FROM proxy_token t WHERE t.kind = 'MCP_ACCESS' ORDER BY t.id`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var id int64
		var patID string
		_ = rows.Scan(&id, &patID)
		want = append(want, fmt.Sprintf(`auth|carol@example.com|auth.token.pat_mcp_access|Token::"%d"|Personal access token minted MCP access token|pat=%s|127.0.0.1|mcp`, id, patID))
	}
	rows.Close()
	if len(want) != 5 {
		t.Fatalf("%d access tokens minted, want 5", len(want))
	}
	got := patAccessAudit(t, e)
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("audit rows:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if !strings.Contains(strings.Join(routetest.AuditRows(t, e), "\n"),
		fmt.Sprintf(`auth|carol@example.com|auth.token.revoke|Token::"%d"|Revoked PAT personal access token owned by carol@example.com|127.0.0.1|console`, pat.ID)) {
		t.Fatalf("no PAT revoke audit row in %v", routetest.AuditRows(t, e))
	}
	routetest.VerifyChain(t, e)
}

func patAccessAudit(t *testing.T, e *routetest.Env) []string {
	t.Helper()
	rows, err := e.St.Pool.Query(context.Background(), `SELECT kind || '|' || principal || '|' || action || '|' || resource || '|' || statement || '|' ||
		coalesce(detail, '') || '|' || coalesce(client_addr, '') || '|' || channel FROM audit_event WHERE action = 'auth.token.pat_mcp_access' ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		_ = rows.Scan(&s)
		out = append(out, s)
	}
	return out
}

func TestPATMCPSwapWithPATsOff(t *testing.T) {
	e := routetest.Setup(t)
	_, secret := insertPAT(t, e, "carol@example.com", "mcp:read", time.Hour)
	(&swapCheck{t, e}).refused("/mcp", secret, http.StatusForbidden, notForMCP, "")
	if n := e.Count(t, `SELECT count(*) FROM proxy_token WHERE kind = 'MCP_ACCESS'`); n != 0 {
		t.Fatalf("minted %d access tokens with PATs off", n)
	}
}

// fakeOwners answers every lookup with owner, or err, and records each address asked about.
type fakeOwners struct {
	owner string
	err   error
	asked []string
}

func (f *fakeOwners) Owner(_ context.Context, ip string) (string, error) {
	f.asked = append(f.asked, ip)
	return f.owner, f.err
}

func TestPATMCPSwapTailnetOwner(t *testing.T) {
	settings := patSettings()
	settings.PATTailnetOwner = true
	owners := &fakeOwners{owner: "Carol@Example.com"}
	e := routetest.SetupConfig(t, routetest.Config{Settings: settings, Owners: owners})
	s := &swapCheck{t, e}
	_, secret := insertPAT(t, e, "carol@example.com", "mcp:read", time.Hour)

	access := s.forwarded("/mcp", secret)
	if strings.Join(owners.asked, ",") != "127.0.0.1" {
		t.Fatalf("asked about %v", owners.asked)
	}
	owners.asked = nil
	if status, body := e.DoHeader(t, http.MethodPost, "/mcp", `{}`, nil, "Authorization", "Bearer "+secret, "X-Forwarded-For", "100.64.0.9"); status != http.StatusTeapot ||
		strings.Join(owners.asked, ",") != "127.0.0.1" {
		t.Fatalf("with X-Forwarded-For from no trusted edge: %d %s, asked about %v", status, body, owners.asked)
	}
	owners.owner = "dave@example.com"
	s.refused("/mcp", secret, http.StatusForbidden, notOwners, "")
	owners.owner, owners.err = "", errors.New("tailnet: ci. is a tagged device")
	s.refused("/mcp", secret, http.StatusForbidden, notOwners, "")
	owners.err = errors.New("tailnet: not joined")
	s.refused("/mcp", secret, http.StatusForbidden, notOwners, "")
	owners.owner, owners.err = "carol@example.com", nil
	if again := s.forwarded("/mcp", secret); again != access {
		t.Fatalf("the owner's device got %q, not the cached %q", again, access)
	}
	if n := e.Count(t, `SELECT count(*) FROM proxy_token WHERE kind = 'MCP_ACCESS'`); n != 1 {
		t.Fatalf("%d access tokens", n)
	}
}

// Under PM_PAT_TAILNET_OWNER a listener without owners, the public one, refuses every PAT.
func TestPATMCPSwapTailnetOwnerOffTheTailnet(t *testing.T) {
	settings := patSettings()
	settings.PATTailnetOwner = true
	e := routetest.SetupConfig(t, routetest.Config{Settings: settings})
	_, secret := insertPAT(t, e, "carol@example.com", "mcp:read", time.Hour)
	(&swapCheck{t, e}).refused("/mcp", secret, http.StatusForbidden, notOwners, "")
	if n := e.Count(t, `SELECT count(*) FROM proxy_token WHERE kind = 'MCP_ACCESS'`); n != 0 {
		t.Fatalf("minted %d access tokens off the tailnet", n)
	}
}

// A PAT is no wire bearer, not even one carrying a wire scope.
func TestPATIsNoWireBearer(t *testing.T) {
	e := routetest.SetupConfig(t, routetest.Config{Settings: patSettings()})
	_, secret := insertPAT(t, e, "carol@example.com", "mcp:read wire", time.Hour)
	if status, body := e.DoHeader(t, http.MethodGet, "/api/datasources", "", nil, "Authorization", "Bearer "+secret); status != http.StatusUnauthorized {
		t.Fatalf("a PAT as the bearer of /api/datasources: %d %s", status, body)
	}
}

// An access token /mcp rejects, as it does once its consent is revoked, is not forwarded again.
func TestPATMCPSwapForgetsARejectedAccessToken(t *testing.T) {
	e := routetest.SetupConfig(t, routetest.Config{Settings: patSettings()})
	_, secret := insertPAT(t, e, "carol@example.com", "mcp:read", time.Hour)
	var seen []string
	reject := true
	h := tokens.MCP(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Header.Get("Authorization"))
		if reject {
			w.WriteHeader(http.StatusUnauthorized)
		}
	}), e.St.Pool, *patSettings(), front.TrustedEdges{}, nil)
	call := func() {
		req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
		req.Header.Set("Authorization", "Bearer "+secret)
		h.ServeHTTP(httptest.NewRecorder(), req)
	}
	call()
	reject = false
	call()
	call()
	if len(seen) != 3 || seen[0] == seen[1] || seen[1] != seen[2] {
		t.Fatalf("forwarded %v", seen)
	}
}

// The swap grants a PAT only the scopes PM_PAT_SCOPES still offers: narrowing it narrows live PATs.
func TestPATMCPSwapUnderNarrowedScopes(t *testing.T) {
	e := routetest.SetupConfig(t, routetest.Config{Settings: patSettings()})
	carol := e.St.WebSession(t, "carol@example.com", "k-carol", "dev-1")
	e.Authz.Allow = carolMayManageTokens
	pat := mintPAT(t, e, carol, `{"kind":"PAT","scopes":["mcp:read","mcp:query"]}`)
	swap := func(scopes ...string) (*httptest.ResponseRecorder, string) {
		t.Helper()
		settings := *patSettings()
		settings.PATScopes = scopes
		var forwarded string
		h := tokens.MCP(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			forwarded = strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		}), e.St.Pool, settings, front.TrustedEdges{}, nil)
		req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
		req.Header.Set("Authorization", "Bearer "+pat.Token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec, forwarded
	}

	_, access := swap("mcp:read")
	var scope, consent string
	if err := e.St.Pool.QueryRow(context.Background(), `SELECT t.scope, c.scope FROM proxy_token t JOIN oauth_consent c ON c.id = t.consent_id
		WHERE t.token_hash = $1 AND t.kind = 'MCP_ACCESS'`, session.TokenHash(access)).Scan(&scope, &consent); err != nil {
		t.Fatalf("forwarded %q: %v", access, err)
	}
	if scope != "mcp:read" || consent != "mcp:read" {
		t.Fatalf("access token scope %q, consent %q, want mcp:read", scope, consent)
	}
	if rec, access := swap("mcp:tokens"); rec.Code != http.StatusForbidden || rec.Body.String() != notForMCP || access != "" {
		t.Fatalf("with none of its scopes offered: %d %s, forwarded %q", rec.Code, rec.Body, access)
	}

	// Only mcp:* scopes reach /mcp, even ones the server offers.
	e.Exec(t, `UPDATE proxy_token SET scope = 'mcp:read wire' WHERE id = $1`, pat.ID)
	_, access = swap("mcp:read", "wire")
	if err := e.St.Pool.QueryRow(context.Background(), `SELECT scope FROM proxy_token WHERE token_hash = $1`, session.TokenHash(access)).Scan(&scope); err != nil || scope != "mcp:read" {
		t.Fatalf("with a non-MCP scope offered: access scope %q, %v", scope, err)
	}
}

// A PAT carries the scopes it was minted with, not every scope the server offers.
func TestPATCarriesOnlyItsOwnScopes(t *testing.T) {
	e := routetest.SetupConfig(t, routetest.Config{Settings: patSettings()})
	carol := e.St.WebSession(t, "carol@example.com", "k-carol", "dev-1")
	e.Authz.Allow = carolMayManageTokens
	pat := mintPAT(t, e, carol, `{"kind":"PAT","scopes":["mcp:read"]}`)
	if got := strings.Join(pat.Scopes, " "); got != "mcp:read" {
		t.Fatalf("issued scopes %q", got)
	}
	var stored string
	if err := e.St.Pool.QueryRow(context.Background(), `SELECT scope FROM proxy_token WHERE id = $1`, pat.ID).Scan(&stored); err != nil || stored != "mcp:read" {
		t.Fatalf("stored scope %q, %v", stored, err)
	}
	var forwarded string
	h := tokens.MCP(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		forwarded = strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	}), e.St.Pool, *patSettings(), front.TrustedEdges{}, nil)
	req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	req.Header.Set("Authorization", "Bearer "+pat.Token)
	h.ServeHTTP(httptest.NewRecorder(), req)
	var scope, consent string
	if err := e.St.Pool.QueryRow(context.Background(), `SELECT t.scope, c.scope FROM proxy_token t JOIN oauth_consent c ON c.id = t.consent_id
		WHERE t.token_hash = $1 AND t.kind = 'MCP_ACCESS'`, session.TokenHash(forwarded)).Scan(&scope, &consent); err != nil {
		t.Fatalf("forwarded %q: %v", forwarded, err)
	}
	if scope != "mcp:read" || consent != "mcp:read" {
		t.Fatalf("access token scope %q, consent %q, want mcp:read", scope, consent)
	}
}
