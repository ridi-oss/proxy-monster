package tokens_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/ridi-oss/proxy-monster/cpgo/internal/dbtest"
	"github.com/ridi-oss/proxy-monster/cpgo/internal/routetest"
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
