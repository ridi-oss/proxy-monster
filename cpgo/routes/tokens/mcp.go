package tokens

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ridi-oss/proxy-monster/cpgo/api"
	"github.com/ridi-oss/proxy-monster/cpgo/audit"
	"github.com/ridi-oss/proxy-monster/cpgo/front"
	"github.com/ridi-oss/proxy-monster/cpgo/session"
	"github.com/ridi-oss/proxy-monster/cpgo/store/db"
)

// Owners names the person who owns the tailnet device at a requester IP.
type Owners interface {
	// Owner is the device owner's login name; an error when ip is no tailnet device or one no person owns.
	Owner(ctx context.Context, ip string) (string, error)
}

const (
	// patClientID is the OAuth client every MCP access token swapped for a PAT is issued to.
	patClientID = "pat"
	// patAccessMinLife is how long a cached access token must still last to be forwarded again.
	patAccessMinLife = 30 * time.Second
)

// MCP serves /mcp requests that carry a personal access token: it swaps the PAT for a short-lived MCP
// access token, which the Kotlin control plane serving /mcp accepts, and hands the request to next.
// Every other request goes to next untouched. owners is nil on every listener but the tailnet's.
func MCP(next http.Handler, pool *pgxpool.Pool, settings session.Settings, edges front.TrustedEdges, owners Owners) http.Handler {
	return &mcpSwap{next: next, pool: pool, settings: settings, edges: edges, owners: owners, cached: map[int64]patAccess{}}
}

type mcpSwap struct {
	next     http.Handler
	pool     *pgxpool.Pool
	settings session.Settings
	edges    front.TrustedEdges
	owners   Owners

	mu     sync.Mutex
	cached map[int64]patAccess
}

// patAccess is the MCP access token last minted for a PAT.
type patAccess struct {
	token   string
	expires time.Time
}

func (m *mcpSwap) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	token, ok := api.Bearer(r)
	p := path.Clean("/" + r.URL.Path)
	if !ok || !strings.HasPrefix(token, patPrefix) || (p != "/mcp" && !strings.HasPrefix(p, "/mcp/")) {
		m.next.ServeHTTP(w, r)
		return
	}
	id, access, err := m.access(r, token)
	var me *api.ManagementError
	switch {
	case errors.As(err, &me):
		if me.Code == api.CodeInvalidToken {
			w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		}
		me.Write(w)
		return
	case err != nil:
		slog.Error("tokens: swapping a personal access token", "err", err)
		api.WriteError(w, api.CodeFallback)
		return
	}
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+access)
	m.next.ServeHTTP(&forgetOnReject{ResponseWriter: w, forget: func() { m.forget(id, access) }}, r)
}

// access is the PAT's id and an MCP access token for it: the cached one while it lasts, else a fresh one.
func (m *mcpSwap) access(r *http.Request, token string) (int64, string, error) {
	ctx := r.Context()
	hash := session.TokenHash(token)
	pat, err := db.New(m.pool).LivePAT(ctx, hash)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, "", api.CodeInvalidToken.Err("kind", "PAT")
	}
	if err != nil {
		return 0, "", err
	}
	// Narrowing PM_PAT_SCOPES narrows every live PAT's access, not only the ones minted after it.
	var scopes []string
	for _, s := range strings.Fields(*pat.Scope) {
		if strings.HasPrefix(s, "mcp:") && slices.Contains(m.settings.PATScopes, s) {
			scopes = append(scopes, s)
		}
	}
	if len(scopes) == 0 {
		return 0, "", api.CodePATNotForMCP.Err()
	}
	scope := session.CanonicalScopes(scopes)
	ip := front.RequesterIP(r, m.edges)
	if m.settings.PATTailnetOwner {
		// Only the tailnet listener has owners: there tsnet attests the requester address, elsewhere a proxy could forge it.
		if m.owners == nil {
			slog.Warn("tokens: refused a personal access token off the tailnet", "pat", pat.ID, "ip", ip)
			return 0, "", api.CodePATDeviceNotOwned.Err()
		}
		owner, err := m.owners.Owner(ctx, ip)
		if err != nil || !strings.EqualFold(owner, pat.Principal) {
			slog.Warn("tokens: refused a personal access token from a device its owner does not own", "pat", pat.ID, "ip", ip, "err", err)
			return 0, "", api.CodePATDeviceNotOwned.Err()
		}
	}
	if access, ok := m.cachedAccess(pat.ID); ok {
		return pat.ID, access, nil
	}
	var minted patAccess
	err = pgx.BeginFunc(ctx, m.pool, func(tx pgx.Tx) error {
		q := db.New(tx)
		// Under the lock a revoke or deprovisioning has either committed, and the PAT is gone, or waits for this mint.
		if err := q.LockPrincipal(ctx, pat.Principal); err != nil {
			return err
		}
		if _, err := q.LivePAT(ctx, hash); errors.Is(err, pgx.ErrNoRows) {
			return api.CodeInvalidToken.Err("kind", "PAT")
		} else if err != nil {
			return err
		}
		now, err := q.ClockNow(ctx)
		if err != nil {
			return err
		}
		minted.expires = now.Add(time.Duration(m.settings.MCPAccessTTL) * time.Second)
		if pat.ExpiresAt.Before(minted.expires) {
			minted.expires = pat.ExpiresAt
		}
		consentID, err := q.UpsertConsent(ctx, db.UpsertConsentParams{Principal: pat.Principal, ClientID: patClientID, Resource: m.settings.MCPResource, Scope: scope})
		if err != nil {
			return err
		}
		minted.token = "pma_" + api.RandomToken(32)
		clientID, family := patClientID, PATFamily(pat.ID)
		tokenID, err := q.MintMcpAccessToken(ctx, db.MintMcpAccessTokenParams{TokenHash: session.TokenHash(minted.token), Principal: pat.Principal,
			ExpiresAt: minted.expires, Resource: &m.settings.MCPResource, ClientID: &clientID, Scope: &scope, RefreshFamily: &family,
			ConsentID: &consentID})
		if err != nil {
			return err
		}
		if err := q.TouchToken(ctx, pat.ID); err != nil {
			return err
		}
		return audit.AuthDetail(ctx, tx, audit.Actor{Principal: pat.Principal, ClientAddr: ip, Channel: "mcp"}, "auth.token.pat_mcp_access",
			audit.Entity("Token", strconv.FormatInt(tokenID, 10)), "Personal access token minted MCP access token", "pat="+strconv.FormatInt(pat.ID, 10))
	})
	if err != nil {
		return 0, "", err
	}
	m.remember(pat.ID, minted)
	return pat.ID, minted.token, nil
}

func (m *mcpSwap) cachedAccess(id int64) (string, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.cached[id]
	return a.token, ok && time.Until(a.expires) >= patAccessMinLife
}

// remember caches a for PAT id, dropping every entry that has expired, a revoked PAT's among them.
func (m *mcpSwap) remember(id int64, a patAccess) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	for k, v := range m.cached {
		if now.After(v.expires) {
			delete(m.cached, k)
		}
	}
	m.cached[id] = a
}

// forget drops access from the cache unless a newer token replaced it.
func (m *mcpSwap) forget(id int64, access string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cached[id].token == access {
		delete(m.cached, id)
	}
}

// forgetOnReject forgets the forwarded access token when /mcp rejects it, as it does once its consent is
// revoked, so the next request mints a fresh one instead of reusing it until it expires.
type forgetOnReject struct {
	http.ResponseWriter
	forget func()
}

func (w *forgetOnReject) WriteHeader(code int) {
	if code == http.StatusUnauthorized {
		w.forget()
	}
	w.ResponseWriter.WriteHeader(code)
}

// Unwrap lets http.ResponseController flush the streamed MCP responses through to the client.
func (w *forgetOnReject) Unwrap() http.ResponseWriter { return w.ResponseWriter }
