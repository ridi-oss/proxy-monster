package daemon

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/ridi-oss/proxy-monster/pmon/driver"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ridi-oss/proxy-monster/pmon/control"
	"github.com/ridi-oss/proxy-monster/pmon/internal/providers"
	"github.com/ridi-oss/proxy-monster/pmon/internal/state"
)

// isolate points the state directory at a temp dir and moves the broker port range out of the way, so a test
// neither touches the real user config nor fights a real daemon (or a sibling test) for 6100+.
func isolate(t *testing.T) {
	t.Helper()
	t.Setenv("PMON_CONFIG_DIR", t.TempDir())
	t.Setenv("PMON_PORT_BASE", fmt.Sprintf("%d", freePortRange(t, 8)))
}

// freePortRange returns the first of n consecutive free ports below Linux's ephemeral range (32768+), so a
// broker on base+1 cannot collide with a test server the kernel placed there. 26000+ keeps clear of the
// cli package's ranges, which run at the same time.
func freePortRange(t *testing.T, n int) int {
	t.Helper()
	for {
		base, ok := 26000+rand.IntN(6700), true
		for p := base; p < base+n && ok; p++ {
			ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p))
			if err != nil {
				ok = false
				continue
			}
			ln.Close()
		}
		if ok {
			return base
		}
	}
}

// freeTCPPort returns a port nothing is listening on, for use as an isolated broker-port base.
func freeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

// fakeCP is a control plane that serves the device-auth flow and the datasource list.
type fakeCP struct {
	*httptest.Server
	datasources []driver.Endpoint
	// mcpRefused makes the MCP token exchange answer 401, as for an ended login; mcpFails makes it answer 500.
	mcpRefused atomic.Bool
	mcpFails   atomic.Bool
	// logouts counts server-side logouts with this login's renewal token; logoutFails makes them answer 500.
	logouts     atomic.Int32
	logoutFails atomic.Bool
}

func newFakeCP(t *testing.T, datasources []driver.Endpoint) *fakeCP {
	return newFakeCPAs(t, "you@example.com", "pmk_tok", datasources)
}

// newFakeCPAs is newFakeCP issuing its own principal and wire token, so a test can tell servers apart.
func newFakeCPAs(t *testing.T, principal, token string, datasources []driver.Endpoint) *fakeCP {
	t.Helper()
	cp := &fakeCP{datasources: datasources}
	cp.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/auth/device/start":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"verificationUri": "https://idp.example/activate", "verificationUriComplete": "https://idp.example/activate?c=1",
				"userCode": "ABCD", "handle": "h-1", "interval": 1,
			})
		case "/auth/device/poll":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"principal": principal, "token": token,
				"expiresAt":    time.Now().Add(12 * time.Hour).Format(time.RFC3339),
				"renewalToken": "pmr_" + token,
			})
		case "/api/datasources":
			if got := r.Header.Get("Authorization"); got != "Bearer "+token {
				t.Errorf("discovery Authorization = %q, want the wire token as a bearer", got)
			}
			_ = json.NewEncoder(w).Encode(cp.datasources)
		case "/auth/session/logout":
			if cp.logoutFails.Load() {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			if r.Header.Get("Authorization") == "Bearer pmr_"+token && r.URL.RawQuery == "" {
				cp.logouts.Add(1)
			}
			w.WriteHeader(http.StatusNoContent)
		case "/auth/session/mcp-token":
			if cp.mcpFails.Load() {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			if cp.mcpRefused.Load() || r.Header.Get("Authorization") != "Bearer pmr_"+token {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"accessToken": "pma_" + token, "scope": "mcp:query mcp:read",
				"expiresAt": time.Now().Add(10 * time.Minute).Format(time.RFC3339),
			})
		case "/api/instance":
			http.NotFound(w, r)
		default:
			t.Errorf("unexpected control-plane path %q", r.URL.Path)
		}
	}))
	t.Cleanup(cp.Close)
	return cp
}

// freePort reserves and releases a port, giving an address nothing is listening on.
func freePort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return addr
}

// waitFor polls cond until it holds or the deadline passes.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// TestLoginOpensBrokersImmediately is the design's central behavior: there is no separate "start brokering"
// step, so a completed login must leave the listeners up and a connection string renderable.
func TestLoginOpensBrokersImmediately(t *testing.T) {
	isolate(t)
	proxyAddr := freePort(t)
	cp := newFakeCP(t, []driver.Endpoint{
		{Name: "acme-mysql", Engine: "mysql", AdvertiseAddr: proxyAddr, CertChainPEM: "abc"},
	})

	d := New("test", providers.Builtins())
	if err := d.ensureLocalPassword(); err != nil {
		t.Fatalf("ensureLocalPassword: %v", err)
	}

	var kinds []string
	if err := d.Login(context.Background(), control.LoginRequest{ControlPlane: cp.URL}, func(ev control.LoginEvent) {
		kinds = append(kinds, ev.Kind)
	}); err != nil {
		t.Fatalf("Login: %v", err)
	}
	if len(kinds) < 2 || kinds[len(kinds)-1] != "done" {
		t.Fatalf("login events = %v, want a prompt then done", kinds)
	}

	s := d.Status()
	if !s.LoggedIn || s.Server("default").Principal != "you@example.com" {
		t.Fatalf("status after login = %+v, want a logged-in principal", s)
	}
	if len(s.Datasources) != 1 {
		t.Fatalf("status datasources = %+v, want exactly the brokered one", s.Datasources)
	}
	ds := s.Datasources[0]
	if !ds.Brokered || ds.LocalPort < state.PortBase() {
		t.Errorf("datasource = %+v, want brokered on a port at or above %d", ds, state.PortBase())
	}
	if !ds.TLSVerified {
		t.Error("datasource reports Pinned=false although the control plane advertised a cert fingerprint")
	}
	// The listener is real: something accepts on the advertised local port.
	c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", ds.LocalPort), 2*time.Second)
	if err != nil {
		t.Fatalf("dial the broker port: %v", err)
	}
	c.Close()

	d.closeAllListeners()
}

func TestMCPTokenComesFromTheLogin(t *testing.T) {
	isolate(t)
	cp := newFakeCP(t, nil)
	d := New("test", providers.Builtins())
	ctx := context.Background()
	if _, err := d.SetServer(control.SetServerRequest{Name: "hr", ControlPlane: cp.URL}); err != nil {
		t.Fatalf("SetServer: %v", err)
	}
	if _, err := d.MCPToken(ctx, control.MCPTokenRequest{Server: "hr"}); err == nil || !strings.Contains(err.Error(), "run `pmon login hr`") {
		t.Errorf("MCPToken before login = %v, want the login hint", err)
	}
	if err := d.Login(ctx, control.LoginRequest{Server: "hr"}, func(control.LoginEvent) {}); err != nil {
		t.Fatalf("Login: %v", err)
	}
	defer d.closeAllListeners()
	tok, err := d.MCPToken(ctx, control.MCPTokenRequest{Server: "hr"})
	if err != nil || tok.Token != "pma_pmk_tok" || tok.URL != cp.URL+"/mcp" || tok.Scope != "mcp:query mcp:read" {
		t.Fatalf("MCPToken = %+v, %v", tok, err)
	}
	cp.mcpRefused.Store(true)
	if _, err := d.MCPToken(ctx, control.MCPTokenRequest{Server: "hr"}); err == nil || !strings.Contains(err.Error(), "has ended — run `pmon login hr`") {
		t.Errorf("MCPToken after the login ended = %v, want the login hint", err)
	}
	if _, err := d.Logout(control.LogoutRequest{Server: "hr"}); err != nil {
		t.Fatalf("Logout: %v", err)
	}
	if _, err := d.MCPToken(ctx, control.MCPTokenRequest{Server: "hr"}); err == nil || !strings.Contains(err.Error(), "not logged in") {
		t.Errorf("MCPToken after logout = %v, want not logged in", err)
	}
}

func TestMCPTokenFallsBackToThePAT(t *testing.T) {
	isolate(t)
	cp := newFakeCP(t, nil)
	d := New("test", providers.Builtins())
	defer d.closeAllListeners()
	ctx := context.Background()
	if _, err := d.SetPAT(ctx, control.SetPATRequest{Server: "hr", Token: "pmp_secret"}); err == nil || !strings.Contains(err.Error(), "pmon login --token --url") {
		t.Errorf("SetPAT to an unknown server = %v, want how to set it", err)
	}
	if res, err := d.SetPAT(ctx, control.SetPATRequest{Server: "hr", ControlPlane: cp.URL, Token: "pma_secret"}); err == nil {
		t.Errorf("SetPAT of a non-PAT = %+v, want it refused", res)
	}
	res, err := d.SetPAT(ctx, control.SetPATRequest{Server: "hr", ControlPlane: cp.URL, Token: "pmp_secret"})
	if err != nil || res.Server != "hr" {
		t.Fatalf("SetPAT = %+v, %v", res, err)
	}
	srv := d.Status().Server("hr")
	if srv == nil || !srv.PAT || srv.LoggedIn || d.Status().LoggedIn {
		t.Fatalf("status with only a PAT = %+v, want the PAT reported and no login", srv)
	}
	if raw, _ := json.Marshal(d.Status()); strings.Contains(string(raw), "pmp_secret") {
		t.Errorf("status carries the PAT itself: %s", raw)
	}

	tok, err := d.MCPToken(ctx, control.MCPTokenRequest{Server: "hr"})
	expiry, _ := time.Parse(time.RFC3339, tok.ExpiresAt)
	if err != nil || tok.Token != "pmp_secret" || !tok.PAT || tok.URL != cp.URL+"/mcp" ||
		time.Until(expiry) < 58*time.Second || time.Until(expiry) > time.Minute {
		t.Fatalf("MCPToken with only a PAT = %+v, %v; want the PAT, re-asked within the minute", tok, err)
	}

	loginTo(t, d, "hr", "")
	if !d.Status().Server("hr").PAT {
		t.Error("a device login dropped the PAT")
	}
	if tok, err := d.MCPToken(ctx, control.MCPTokenRequest{Server: "hr"}); err != nil || tok.Token != "pma_pmk_tok" || tok.PAT {
		t.Errorf("MCPToken with a live login = %+v, %v; want the login's token", tok, err)
	}
	cp.mcpRefused.Store(true)
	if tok, err := d.MCPToken(ctx, control.MCPTokenRequest{Server: "hr"}); err != nil || tok.Token != "pmp_secret" {
		t.Errorf("MCPToken after the login ended = %+v, %v; want the PAT", tok, err)
	}
	cp.mcpRefused.Store(false)
	cp.mcpFails.Store(true)
	if tok, err := d.MCPToken(ctx, control.MCPTokenRequest{Server: "hr"}); err == nil {
		t.Errorf("MCPToken with the exchange failing = %+v; want the error, not the PAT", tok)
	}
	cp.mcpFails.Store(false)
	cp.Close()
	if tok, err := d.MCPToken(ctx, control.MCPTokenRequest{Server: "hr"}); err == nil || tok.Token != "" {
		t.Errorf("MCPToken with the control plane unreachable = %+v, %v; want the error, not the PAT", tok, err)
	}
}

// SetPAT sets the URL, then stores the token; a URL change in between must not get the token.
func TestStorePATRefusesAServerMovedMeanwhile(t *testing.T) {
	moved := &state.Server{ID: "id-1", ControlPlane: "https://elsewhere.example"}
	c := &state.Config{Servers: map[string]*state.Server{"hr": moved}}
	seen := &state.Server{ID: "id-1", ControlPlane: "https://elsewhere.example"}
	if err := storePAT("hr", seen, "https://pm.example", "pmp_secret")(c); err == nil || moved.PAT != "" {
		t.Errorf("storePAT onto a server moved off its URL = %v, PAT %q; want it refused", err, moved.PAT)
	}
	if err := storePAT("hr", seen, "https://elsewhere.example", "pmp_secret")(c); err != nil || moved.PAT != "pmp_secret" {
		t.Errorf("storePAT onto the server at its URL = %v, PAT %q; want it stored", err, moved.PAT)
	}
}

// A PAT belongs to the control plane it was created on, so whatever ends the server's login drops it too.
func TestLogoutUnsetAndMoveDropThePAT(t *testing.T) {
	isolate(t)
	cp := newFakeCP(t, nil)
	d := New("test", providers.Builtins())
	defer d.closeAllListeners()
	ctx := context.Background()
	setPAT := func() {
		t.Helper()
		if _, err := d.SetPAT(ctx, control.SetPATRequest{Server: "hr", ControlPlane: cp.URL, Token: "pmp_secret"}); err != nil {
			t.Fatalf("SetPAT: %v", err)
		}
	}
	dropped := func(what string) {
		t.Helper()
		onDisk, err := state.Load()
		if err != nil {
			t.Fatal(err)
		}
		if srv := onDisk.Servers["hr"]; srv != nil && srv.PAT != "" {
			t.Errorf("PAT on disk after %s", what)
		}
		if srv := d.Status().Server("hr"); srv != nil && srv.PAT {
			t.Errorf("status reports a PAT after %s", what)
		}
	}

	setPAT()
	if _, err := d.Logout(control.LogoutRequest{Server: "hr"}); err != nil {
		t.Fatalf("Logout: %v", err)
	}
	dropped("logout")
	if _, err := d.MCPToken(ctx, control.MCPTokenRequest{Server: "hr"}); err == nil || !strings.Contains(err.Error(), "`pmon login --token hr`") {
		t.Errorf("MCPToken with neither = %v, want both ways in", err)
	}

	setPAT()
	res, err := d.SetServer(control.SetServerRequest{Name: "hr", ControlPlane: "https://elsewhere.example"})
	if err != nil || !res.LoggedOut {
		t.Errorf("moving a server with a PAT = %+v, %v; want it reported logged out", res, err)
	}
	dropped("a URL change")

	setPAT()
	if _, err := d.UnsetServer(control.UnsetServerRequest{Name: "hr"}); err != nil {
		t.Fatalf("UnsetServer: %v", err)
	}
	if _, err := d.SetServer(control.SetServerRequest{Name: "hr", ControlPlane: cp.URL}); err != nil {
		t.Fatalf("SetServer: %v", err)
	}
	dropped("unset and set again")
}

func TestLogoutEndsTheLoginOnTheServer(t *testing.T) {
	isolate(t)
	cp := newFakeCP(t, nil)
	d := New("test", providers.Builtins())
	ctx := context.Background()
	login := func() {
		t.Helper()
		if err := d.Login(ctx, control.LoginRequest{Server: "hr", ControlPlane: cp.URL}, func(control.LoginEvent) {}); err != nil {
			t.Fatalf("Login: %v", err)
		}
	}
	defer d.closeAllListeners()

	login()
	if notEnded, err := d.Logout(control.LogoutRequest{Server: "hr"}); err != nil || len(notEnded) != 0 || cp.logouts.Load() != 1 {
		t.Fatalf("Logout = %v, %v; server logouts = %d, want one ended on the server", notEnded, err, cp.logouts.Load())
	}
	if _, err := d.Logout(control.LogoutRequest{Server: "hr"}); err != nil || cp.logouts.Load() != 1 {
		t.Errorf("a second logout called the server again (%d) or failed: %v", cp.logouts.Load(), err)
	}

	login()
	cp.logoutFails.Store(true)
	notEnded, err := d.Logout(control.LogoutRequest{All: true})
	if err != nil || len(notEnded) != 1 || notEnded[0] != "hr" {
		t.Errorf("Logout with the server failing = %v, %v; want hr reported", notEnded, err)
	}
	if d.Status().Server("hr").LoggedIn {
		t.Error("a failed server logout must still clear the login here")
	}
	cp.logoutFails.Store(false)

	login()
	other := newFakeCP(t, nil)
	if res, err := d.SetServer(control.SetServerRequest{Name: "hr", ControlPlane: other.URL}); err != nil || !res.LoggedOut || res.NotEndedOnServer || cp.logouts.Load() != 2 {
		t.Errorf("URL change = %+v, %v; server logouts = %d, want the old login ended", res, err, cp.logouts.Load())
	}

	if _, err := d.SetServer(control.SetServerRequest{Name: "hr", ControlPlane: cp.URL}); err != nil {
		t.Fatalf("SetServer: %v", err)
	}
	login()
	if notEnded, err := d.UnsetServer(control.UnsetServerRequest{Name: "hr"}); err != nil || len(notEnded) != 0 || cp.logouts.Load() != 3 {
		t.Errorf("UnsetServer = %v, %v; server logouts = %d, want the login ended", notEnded, err, cp.logouts.Load())
	}
}

func TestReloginEndsTheReplacedLoginOnTheServer(t *testing.T) {
	isolate(t)
	var polls atomic.Int32
	var mu sync.Mutex
	var ended []string
	var endFails atomic.Bool
	cp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/auth/device/start":
			_ = json.NewEncoder(w).Encode(map[string]any{"verificationUri": "https://idp.example/activate", "userCode": "ABCD", "handle": "h-1", "interval": 1})
		case "/auth/device/poll":
			n := polls.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"principal": "you@example.com", "token": "pmk_tok",
				"expiresAt":    time.Now().Add(12 * time.Hour).Format(time.RFC3339),
				"renewalToken": fmt.Sprintf("pmr_%d", n),
			})
		case "/auth/session/logout":
			if endFails.Load() {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			mu.Lock()
			ended = append(ended, strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")+"?"+r.URL.RawQuery)
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		case "/api/datasources":
			_ = json.NewEncoder(w).Encode([]driver.Endpoint{})
		}
	}))
	defer cp.Close()
	d := New("test", providers.Builtins())
	defer d.closeAllListeners()
	login := func() control.LoginEvent {
		t.Helper()
		var done control.LoginEvent
		if err := d.Login(context.Background(), control.LoginRequest{Server: "hr", ControlPlane: cp.URL}, func(ev control.LoginEvent) {
			if ev.Kind == "done" {
				done = ev
			}
		}); err != nil {
			t.Fatalf("Login: %v", err)
		}
		return done
	}
	endedTokens := func() []string { mu.Lock(); defer mu.Unlock(); return slices.Clone(ended) }

	if ev := login(); ev.ReplacedNotEndedOnServer || len(endedTokens()) != 0 {
		t.Fatalf("a first login ended %v on the server (warning %v); there was nothing to replace", endedTokens(), ev.ReplacedNotEndedOnServer)
	}
	if ev := login(); ev.ReplacedNotEndedOnServer || !slices.Equal(endedTokens(), []string{"pmr_1?replaced=true"}) {
		t.Errorf("a re-login ended %v (warning %v); want only the replaced pmr_1, as replaced", endedTokens(), ev.ReplacedNotEndedOnServer)
	}

	endFails.Store(true)
	if ev := login(); !ev.ReplacedNotEndedOnServer {
		t.Error("a re-login whose replaced login could not be ended must say so")
	}
	if !d.Status().Server("hr").LoggedIn {
		t.Error("failing to end the replaced login must not cost the new one")
	}
}

// TestBrokeringImpliesALocalPassword locks the invariant a connection string depends on: if any broker is
// listening, the sticky loopback password exists — otherwise `pmon show` would emit a string with an empty
// password. Asserted without the explicit ensureLocalPassword() that Run does, so the guarantee holds on every
// path that opens listeners, not just at startup.
func TestBrokeringImpliesALocalPassword(t *testing.T) {
	isolate(t)
	cp := newFakeCP(t, []driver.Endpoint{
		{Name: "acme-mysql", Engine: "mysql", AdvertiseAddr: freePort(t)},
	})

	d := New("test", providers.Builtins())
	if err := d.Login(context.Background(), control.LoginRequest{ControlPlane: cp.URL}, func(control.LoginEvent) {}); err != nil {
		t.Fatalf("Login: %v", err)
	}
	defer d.closeAllListeners()

	s := d.Status()
	if len(s.Datasources) == 0 || !s.Datasources[0].Brokered {
		t.Fatal("expected a brokered datasource")
	}
	if s.LocalPassword == "" {
		t.Error("a broker is listening but Status carries no local password; `pmon show` would emit an empty one")
	}
}

// TestStatusReportsUnbrokerableDatasourcesWithAReason: an unsupported or address-less datasource must still
// appear with an explanation rather than silently shortening the list.
func TestStatusReportsUnbrokerableDatasourcesWithAReason(t *testing.T) {
	isolate(t)
	cp := newFakeCP(t, []driver.Endpoint{
		{Name: "unsupported", Engine: "sqlite", AdvertiseAddr: freePort(t)},
		{Name: "no-addr", Engine: "mysql"},
	})

	d := New("test", providers.Builtins())
	if err := d.Login(context.Background(), control.LoginRequest{ControlPlane: cp.URL}, func(control.LoginEvent) {}); err != nil {
		t.Fatalf("Login: %v", err)
	}
	defer d.closeAllListeners()

	s := d.Status()
	if len(s.Datasources) != 2 {
		t.Fatalf("datasources = %+v, want both unbrokerable ones listed", s.Datasources)
	}
	for _, ds := range s.Datasources {
		if ds.Brokered {
			t.Errorf("%s reports Brokered=true", ds.Name)
		}
		if ds.Reason == "" {
			t.Errorf("%s has no Reason; a peer would show a blank explanation", ds.Name)
		}
	}
}

// TestRediscoveryClosesARevokedDatasource covers the security-relevant half of discovery: a datasource that
// drops out of the connectable set must stop being brokered, or the daemon keeps handing the wire token to an
// address the principal is no longer authorized for.
func TestRediscoveryClosesARevokedDatasource(t *testing.T) {
	isolate(t)
	proxyAddr := freePort(t)
	cp := newFakeCP(t, []driver.Endpoint{
		{Name: "acme-mysql", Engine: "mysql", AdvertiseAddr: proxyAddr},
	})

	d := New("test", providers.Builtins())
	ctx := context.Background()
	if err := d.Login(ctx, control.LoginRequest{ControlPlane: cp.URL}, func(control.LoginEvent) {}); err != nil {
		t.Fatalf("Login: %v", err)
	}
	defer d.closeAllListeners()

	port := d.Status().Datasources[0].LocalPort
	if port == 0 {
		t.Fatal("no local port assigned after login")
	}

	// Revoke it, then rediscover.
	cp.datasources = nil
	d.openListeners(ctx)

	s := d.Status()
	for _, ds := range s.Datasources {
		if ds.Name == "acme-mysql" && ds.Brokered {
			t.Fatal("a revoked datasource is still brokered")
		}
	}
	waitFor(t, "the revoked broker port to close", func() bool {
		c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 200*time.Millisecond)
		if err != nil {
			return true
		}
		c.Close()
		return false
	})

	// The sticky port assignment survives, so a later re-grant reuses the same saved connection string.
	cfg, err := state.Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if srvOf(cfg).Ports["acme-mysql"] != port {
		t.Errorf("sticky port for a revoked datasource = %d, want it kept at %d", srvOf(cfg).Ports["acme-mysql"], port)
	}
}

// TestLogoutClosesBrokersButKeepsTheDaemonIdle: logout must not stop the daemon, because a peer has to be able
// to log back in through it.
func TestLogoutClosesBrokersButKeepsTheDaemonIdle(t *testing.T) {
	isolate(t)
	cp := newFakeCP(t, []driver.Endpoint{
		{Name: "acme-mysql", Engine: "mysql", AdvertiseAddr: freePort(t)},
	})

	d := New("test", providers.Builtins())
	if err := d.Login(context.Background(), control.LoginRequest{ControlPlane: cp.URL}, func(control.LoginEvent) {}); err != nil {
		t.Fatalf("Login: %v", err)
	}
	port := d.Status().Datasources[0].LocalPort

	if _, err := d.Logout(control.LogoutRequest{}); err != nil {
		t.Fatalf("Logout: %v", err)
	}
	s := d.Status()
	if s.LoggedIn || s.Server("default").Principal != "" {
		t.Errorf("status after logout = %+v, want logged out", s)
	}
	if len(s.Datasources) != 0 {
		t.Errorf("datasources after logout = %+v, want none", s.Datasources)
	}
	waitFor(t, "the broker port to close after logout", func() bool {
		c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 200*time.Millisecond)
		if err != nil {
			return true
		}
		c.Close()
		return false
	})

	// Credentials are gone from disk, but the sticky local password survives — a re-login must not invalidate
	// saved client connections.
	cfg, err := state.Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if srvOf(cfg).Token != "" || srvOf(cfg).RenewalToken != "" {
		t.Errorf("logout left credentials on disk: %+v", cfg)
	}
	if cfg.LocalPassword == "" {
		t.Error("logout cleared the sticky local password; saved connections would break on the next login")
	}
}

// TestDiscoveryFailureIsSurfacedNotFatal: a control plane that is down must leave the daemon running with a
// visible error, so a peer shows "discovery failing" instead of an empty list that reads as "no access".
func TestDiscoveryFailureIsSurfacedNotFatal(t *testing.T) {
	isolate(t)
	if err := state.Update(func(c *state.Config) error {
		srvOf(c).ControlPlane = "http://127.0.0.1:1" // nothing listening
		srvOf(c).Principal, srvOf(c).Token = "you@example.com", "pmk_tok"
		return nil
	}); err != nil {
		t.Fatalf("seed config: %v", err)
	}

	d := New("test", providers.Builtins())
	cfg, err := state.Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	d.cfg = cfg.Clone()
	d.openListeners(context.Background())

	s := d.Status()
	if s.Server("default").LastDiscoveryError == "" {
		t.Error("a failed discovery left LastDiscoveryError empty; the peer would show a blank list with no reason")
	}
	if len(s.Datasources) != 0 {
		t.Errorf("datasources = %+v, want none after a failed discovery", s.Datasources)
	}
}

// TestConcurrentDiscoveryKeepsTheStickyPort covers the race between a login and the rediscover ticker (or a
// peer's /reload): two passes could each see a datasource as needing a listener, and the loser's bind would
// fail on the winner's port and then FREE the sticky assignment — leaving the datasource brokered but reporting
// port 0, so `pmon show` emitted a connection string with port 0.
func TestConcurrentDiscoveryKeepsTheStickyPort(t *testing.T) {
	isolate(t)
	cp := newFakeCP(t, []driver.Endpoint{
		{Name: "acme-mysql", Engine: "mysql", AdvertiseAddr: freePort(t)},
	})

	d := New("test", providers.Builtins())
	ctx := context.Background()
	// Seed credentials WITHOUT opening listeners, so every racing pass below starts from "no listener yet" —
	// the state in which two passes both decide the datasource needs one. Logging in first would open the
	// listener and close the window the race lives in.
	if err := state.Update(func(c *state.Config) error {
		srvOf(c).ControlPlane = cp.URL
		srvOf(c).Principal, srvOf(c).Token = "you@example.com", "pmk_tok"
		return nil
	}); err != nil {
		t.Fatalf("seed: %v", err)
	}
	cfg, err := state.Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	d.cfg = cfg.Clone()
	defer d.closeAllListeners()

	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() { defer wg.Done(); d.openListeners(ctx) }()
	}
	wg.Wait()

	want := state.PortBase()

	s := d.Status()
	if len(s.Datasources) != 1 {
		t.Fatalf("datasources = %+v, want exactly one", s.Datasources)
	}
	if got := s.Datasources[0]; got.LocalPort != want || !got.Brokered {
		t.Errorf("after concurrent discovery: port %d brokered=%v, want port %d still brokered",
			got.LocalPort, got.Brokered, want)
	}
	onDisk, err := state.Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if srvOf(onDisk).Ports["acme-mysql"] != want {
		t.Errorf("sticky port on disk = %d, want %d preserved", srvOf(onDisk).Ports["acme-mysql"], want)
	}
}

// TestStaleRenewalDoesNotClobberANewerSession: a renewal in flight when a login lands must be discarded. Left
// unguarded it wrote the OLD session's wire token over the new one, pairing it with the new session's principal
// and renewal secret.
func TestStaleRenewalDoesNotClobberANewerSession(t *testing.T) {
	isolate(t)
	d := New("test", providers.Builtins())

	// Pin the interleaving a login completing mid-round-trip produces: the request ARRIVING proves the renewal
	// already snapshotted the old session, so the test swaps in the new one only then, and the response that
	// comes back is genuinely stale. Without this handshake the snapshot could read the NEW session, in which
	// case applying the result would be correct and the test would prove nothing.
	requestArrived := make(chan struct{})
	loginLanded := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer pmr_old" {
			t.Errorf("renew presented %q, want the OLD session's renewal token", got)
		}
		close(requestArrived)
		<-loginLanded
		_ = json.NewEncoder(w).Encode(map[string]any{
			"token":     "tok-renewed-from-OLD-session",
			"expiresAt": time.Now().Add(12 * time.Hour).Format(time.RFC3339),
		})
	}))
	defer srv.Close()

	// Seed a session whose token is close enough to expiry that a renewal is due.
	if err := state.Update(func(c *state.Config) error {
		srvOf(c).ControlPlane = srv.URL
		srvOf(c).Principal, srvOf(c).Token = "you@example.com", "tok-old"
		srvOf(c).RenewalToken = "pmr_old"
		srvOf(c).ExpiresAt = time.Now().Add(1 * time.Minute).Format(time.RFC3339)
		return nil
	}); err != nil {
		t.Fatalf("seed: %v", err)
	}
	cfg, err := state.Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	d.cfg = cfg.Clone()

	done := make(chan struct{})
	go func() { defer close(done); d.maybeRenew(context.Background()) }()

	// A login lands while the renewal is in flight, replacing the whole session — ON DISK as well as in memory,
	// the way Login actually does it, so the guards that re-check under the config lock are exercised.
	<-requestArrived
	if err := state.Update(func(c *state.Config) error {
		srvOf(c).Principal, srvOf(c).Token, srvOf(c).RenewalToken = "new@example.com", "tok-new", "pmr_new"
		return nil
	}); err != nil {
		t.Fatalf("simulate login: %v", err)
	}
	d.mu.Lock()
	srvOf(&d.cfg).Principal, srvOf(&d.cfg).Token, srvOf(&d.cfg).RenewalToken = "new@example.com", "tok-new", "pmr_new"
	d.mu.Unlock()
	close(loginLanded)
	<-done

	s := *srvOf(ptr(d.snapshot()))
	if s.Token != "tok-new" || s.RenewalToken != "pmr_new" {
		t.Errorf("a stale renewal disturbed the newer session in memory: token=%q renewal=%q", s.Token, s.RenewalToken)
	}
	// And on DISK — that is what the next daemon start reads, so a stale token persisted there outlives the
	// process even if memory looked right.
	onDisk, err := state.Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if srvOf(onDisk).Token != "tok-new" || srvOf(onDisk).RenewalToken != "pmr_new" {
		t.Errorf("a stale renewal was persisted: disk token=%q renewal=%q", srvOf(onDisk).Token, srvOf(onDisk).RenewalToken)
	}
	// And a refusal for the superseded session must not demand reauth for the fresh one.
	if d.Status().Server("default").ReauthRequired {
		t.Error("ReauthRequired set from a superseded session's renewal")
	}
}

// TestRenewalWithNoExpiryIsRetriedNotPersisted: persisting an empty ExpiresAt would make every later tick fail
// to parse it, so the daemon would silently stop renewing forever.
func TestRenewalWithNoExpiryIsRetriedNotPersisted(t *testing.T) {
	isolate(t)
	var calls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		_ = json.NewEncoder(w).Encode(map[string]any{"token": "tok-fresh"}) // no expiresAt
	}))
	defer srv.Close()

	d := New("test", providers.Builtins())
	if err := state.Update(func(c *state.Config) error {
		srvOf(c).ControlPlane = srv.URL
		srvOf(c).Principal, srvOf(c).Token = "you@example.com", "tok-old"
		srvOf(c).RenewalToken = "pmr_x"
		srvOf(c).ExpiresAt = time.Now().Add(1 * time.Minute).Format(time.RFC3339)
		return nil
	}); err != nil {
		t.Fatalf("seed: %v", err)
	}
	cfg, err := state.Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	d.cfg = cfg.Clone()

	d.maybeRenew(context.Background())
	if calls != 1 {
		t.Fatalf("renew calls = %d, want 1", calls)
	}
	s := *srvOf(ptr(d.snapshot()))
	if s.Token != "tok-old" {
		t.Errorf("token = %q, want the old one kept (an expiry-less renewal must not be persisted)", s.Token)
	}
	// Still due, so the next tick retries rather than going quiet.
	d.maybeRenew(context.Background())
	if calls != 2 {
		t.Errorf("renew calls = %d after a second tick, want 2 (it must keep retrying)", calls)
	}
}

// TestLiveConnsCountsARealConnection locks the number the stop/restart confirmation depends on: it is what warns
// a user before their in-flight queries are dropped, so an undercount would silently kill live work. Asserted
// through a real dial to the broker port rather than a direct trackConn call.
func TestLiveConnsCountsARealConnection(t *testing.T) {
	isolate(t)
	cp := newFakeCP(t, []driver.Endpoint{
		{Name: "acme-mysql", Engine: "mysql", AdvertiseAddr: freePort(t)},
	})
	d := New("test", providers.Builtins())
	if err := d.Login(context.Background(), control.LoginRequest{ControlPlane: cp.URL}, func(control.LoginEvent) {}); err != nil {
		t.Fatalf("Login: %v", err)
	}
	defer d.closeAllListeners()

	port := d.Status().Datasources[0].LocalPort
	c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 2*time.Second)
	if err != nil {
		t.Fatalf("dial the broker port: %v", err)
	}
	defer c.Close()

	// The broker registers the connection on its own goroutine, so poll rather than assume it is immediate.
	waitFor(t, "the connection to be counted in Status", func() bool {
		return d.Status().Datasources[0].LiveConns == 1
	})
	total := d.Status()
	if got := total.TotalLiveConns(); got != 1 {
		t.Errorf("TotalLiveConns() = %d, want 1 (this is what the stop confirmation reads)", got)
	}

	c.Close()
	waitFor(t, "the closed connection to be dropped from the count", func() bool {
		s := d.Status()
		return s.TotalLiveConns() == 0
	})
}

// TestTrackedConnectionsAreNeverInvisibleToStatus is the guard for a real undercount: LiveConns used to be
// emitted only for datasources present in BOTH the listener and datasource maps, so a session whose datasource
// had been pruned — revoked mid-query, or a broker still parked in the upstream handshake — counted as ZERO.
// stop/quit read this number to decide whether to warn, so an invisible session is an in-flight query dropped
// with no confirmation at all.
func TestTrackedConnectionsAreNeverInvisibleToStatus(t *testing.T) {
	isolate(t)
	d := New("test", providers.Builtins())

	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	// Registered with NO listener and NO discovered datasource — exactly the pruned-mid-session state.
	tracked := d.trackConn(dsKey{"default", "acme-mysql"}, server)
	defer tracked.Close()

	s := d.Status()
	if got := s.TotalLiveConns(); got != 1 {
		t.Errorf("TotalLiveConns() = %d, want 1: a tracked session with no listener row must still be counted", got)
	}
	// And it must be visible as a row, with a reason, rather than silently absent from the list.
	var found bool
	for _, ds := range s.Datasources {
		if ds.Name == "acme-mysql" {
			found = true
			if ds.LiveConns != 1 {
				t.Errorf("row LiveConns = %d, want 1", ds.LiveConns)
			}
			if ds.Brokered {
				t.Error("row reports Brokered=true with no listener")
			}
			if ds.Reason == "" {
				t.Error("row has no Reason; a peer would show a blank explanation")
			}
		}
	}
	if !found {
		t.Error("a datasource with a live session is missing from Status entirely")
	}
}

// TestLogoutDuringDiscoveryLeavesNoListener covers a leak that made `pmon logout` report the opposite of the
// truth: openListeners snapshots the login, does network I/O, then binds — so a logout landing in that window
// left an open loopback port that no later pass reaps (each returns early once logged out), while the CLI printed
// "the brokers are closed and the daemon is idle".
func TestLogoutDuringDiscoveryLeavesNoListener(t *testing.T) {
	isolate(t)

	discovering := make(chan struct{})
	release := make(chan struct{})
	cp := newFakeCP(t, []driver.Endpoint{
		{Name: "acme-mysql", Engine: "mysql", AdvertiseAddr: freePort(t)},
	})
	// Wrap discovery so the test can land a logout while it is in flight.
	gate := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/datasources" {
			close(discovering)
			<-release
		}
		http.Redirect(w, r, cp.URL+r.URL.Path+"?"+r.URL.RawQuery, http.StatusTemporaryRedirect)
	}))
	defer gate.Close()

	d := New("test", providers.Builtins())
	if err := state.Update(func(c *state.Config) error {
		srvOf(c).ControlPlane = gate.URL
		srvOf(c).Principal, srvOf(c).Token = "you@example.com", "pmk_tok"
		return nil
	}); err != nil {
		t.Fatalf("seed: %v", err)
	}
	cfg, err := state.Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	d.cfg = cfg.Clone()

	done := make(chan struct{})
	go func() { defer close(done); d.openListeners(context.Background()) }()

	<-discovering
	if _, err := d.Logout(control.LogoutRequest{}); err != nil {
		t.Fatalf("Logout: %v", err)
	}
	close(release)
	<-done

	s := d.Status()
	if s.LoggedIn {
		t.Fatal("still logged in after Logout")
	}
	d.mu.Lock()
	leaked := len(d.listeners)
	d.mu.Unlock()
	if leaked != 0 {
		t.Errorf("%d listener(s) left open after a logout during discovery; the CLI reports the brokers closed", leaked)
	}
	for _, ds := range s.Datasources {
		if ds.Brokered {
			t.Errorf("logged out but %q still reports Brokered=true on port %d", ds.Name, ds.LocalPort)
		}
	}
}

// TestLogoutClosesEstablishedSessions: closing a listener only stops NEW accepts, so without closing tracked
// connections a logged-out daemon kept piping live sessions under the credentials just cleared — meaning
// `pmon logout` did not actually close the brokers.
func TestLogoutClosesEstablishedSessions(t *testing.T) {
	isolate(t)
	d := New("test", providers.Builtins())
	if _, err := d.SetServer(control.SetServerRequest{Name: "default", ControlPlane: "http://cp"}); err != nil {
		t.Fatal(err)
	}

	// A registered connection stands in for an established session (the broker registers before piping).
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	tracked := d.trackConn(dsKey{"default", "acme-mysql"}, server)
	defer tracked.Close()

	// The tracked session is visible in the count even with no listener for it, which is what stop/quit read
	// before dropping live queries.
	before := d.Status()
	if got := before.TotalLiveConns(); got != 1 {
		t.Fatalf("TotalLiveConns() = %d before logout, want 1 (a tracked session must never be invisible)", got)
	}
	if _, err := d.Logout(control.LogoutRequest{}); err != nil {
		t.Fatalf("Logout: %v", err)
	}

	// The session's socket must be closed, which is what unblocks its pipe. A closed net.Pipe returns
	// io.ErrClosedPipe immediately, so no deadline is needed — and setting one would itself fail.
	if _, err := server.Read(make([]byte, 1)); err == nil {
		t.Error("the established session survived logout; it must be closed")
	}
}

// TestRevocationClosesEstablishedSessions: same for a datasource that drops out of the connectable set — an open
// session would otherwise keep piping to an address the principal is no longer authorized for.
func TestRevocationClosesEstablishedSessions(t *testing.T) {
	isolate(t)
	cp := newFakeCP(t, []driver.Endpoint{
		{Name: "acme-mysql", Engine: "mysql", AdvertiseAddr: freePort(t)},
	})

	d := New("test", providers.Builtins())
	ctx := context.Background()
	if err := d.Login(ctx, control.LoginRequest{ControlPlane: cp.URL}, func(control.LoginEvent) {}); err != nil {
		t.Fatalf("Login: %v", err)
	}
	defer d.closeAllListeners()

	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	tracked := d.trackConn(dsKey{"default", "acme-mysql"}, server)
	defer tracked.Close()

	cp.datasources = nil // revoke
	d.openListeners(ctx)

	if _, err := server.Read(make([]byte, 1)); err == nil {
		t.Error("a session on a revoked datasource survived; it must be closed")
	}
}

// TestRenewalDoesNotResurrectALoggedOutSession: a renewal in flight when a logout lands must not write a token
// back. LoggedIn() needs only a token + control plane, so the daemon would report itself logged in again with no
// principal and no renewal secret.
func TestRenewalDoesNotResurrectALoggedOutSession(t *testing.T) {
	isolate(t)
	d := New("test", providers.Builtins())

	requestArrived := make(chan struct{})
	logoutDone := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/instance" {
			http.NotFound(w, r)
			return
		}
		close(requestArrived)
		<-logoutDone
		_ = json.NewEncoder(w).Encode(map[string]any{
			"token":     "tok-renewed-after-logout",
			"expiresAt": time.Now().Add(12 * time.Hour).Format(time.RFC3339),
		})
	}))
	defer srv.Close()

	if err := state.Update(func(c *state.Config) error {
		srvOf(c).ControlPlane = srv.URL
		srvOf(c).Principal, srvOf(c).Token = "you@example.com", "tok-old"
		srvOf(c).RenewalToken = "pmr_old"
		srvOf(c).ExpiresAt = time.Now().Add(1 * time.Minute).Format(time.RFC3339)
		return nil
	}); err != nil {
		t.Fatalf("seed: %v", err)
	}
	cfg, err := state.Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	d.cfg = cfg.Clone()

	done := make(chan struct{})
	go func() { defer close(done); d.maybeRenew(context.Background()) }()

	<-requestArrived
	if _, err := d.Logout(control.LogoutRequest{}); err != nil {
		t.Fatalf("Logout: %v", err)
	}
	close(logoutDone)
	<-done

	if s := d.Status(); s.LoggedIn {
		t.Errorf("a renewal resurrected a logged-out session: principal=%q loggedIn=%v", s.Server("default").Principal, s.LoggedIn)
	}
	onDisk, err := state.Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if srvOf(onDisk).Token != "" {
		t.Errorf("logged-out config carries token %q; a stale renewal wrote it back", srvOf(onDisk).Token)
	}
}

// TestSubscribeDropsRatherThanBlocking: a stuck peer must never wedge the daemon, so publish drops events past
// the buffer instead of blocking on the channel.
func TestSubscribeDropsRatherThanBlocking(t *testing.T) {
	isolate(t)
	d := New("test", providers.Builtins())
	_, cancel := d.Subscribe() // never drained
	defer cancel()

	done := make(chan struct{})
	go func() {
		for range 1000 {
			d.publish(control.Event{Kind: "status"})
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("publish blocked on an undrained subscriber; a stuck peer would wedge the daemon")
	}
}

// TestRenewLeadIsNeverNarrowerThanTheSampleInterval: the renewal loop only checks every renewCheckInterval, so a
// lead shorter than that can fall entirely between two checks and the token expires un-renewed. Sizing the lead
// to a short token's lifetime must not trade "renews every tick" for "never renews" — the control plane clamps
// TTL to a 60s floor, so those tokens are real.
func TestRenewLeadIsNeverNarrowerThanTheSampleInterval(t *testing.T) {
	floor := 2 * renewCheckInterval
	for _, ttl := range []time.Duration{60 * time.Second, 2 * time.Minute, 10 * time.Minute, 12 * time.Hour} {
		issued := time.Now()
		expiry := issued.Add(ttl)
		cfg := state.Server{IssuedAt: issued.Format(time.RFC3339), ExpiresAt: expiry.Format(time.RFC3339)}
		lead := renewLead(cfg, expiry)
		if lead < floor {
			t.Errorf("ttl %s: lead %s is narrower than %s, so the loop can skip past expiry", ttl, lead, floor)
		}
		if lead > maxRenewLeadTime {
			t.Errorf("ttl %s: lead %s exceeds the %s cap", ttl, lead, maxRenewLeadTime)
		}
	}
	// A config predating IssuedAt falls back to the fixed cap rather than computing a nonsense lifetime.
	expiry := time.Now().Add(12 * time.Hour)
	if lead := renewLead(state.Server{}, expiry); lead != maxRenewLeadTime {
		t.Errorf("legacy config (no IssuedAt) lead = %s, want the %s fallback", lead, maxRenewLeadTime)
	}
}

// TestStatusReportsThePersistedLocalPassword: the in-memory copy is only populated by ensureLocalPassword, and
// Run tolerates that failing — so a daemon whose config already holds a password must still report it, or
// `pmon show` emits a connection string with an EMPTY password while brokers are listening.
func TestStatusReportsThePersistedLocalPassword(t *testing.T) {
	isolate(t)
	if err := state.Update(func(c *state.Config) error {
		srvOf(c).ControlPlane, srvOf(c).Principal, srvOf(c).Token = "http://cp", "you@example.com", "pmk_tok"
		c.LocalPassword = "pmlocal_fromDisk"
		return nil
	}); err != nil {
		t.Fatalf("seed: %v", err)
	}
	cfg, err := state.Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	d := New("test", providers.Builtins())
	d.cfg = cfg.Clone() // as Run does, without calling ensureLocalPassword

	if got := d.Status().LocalPassword; got != "pmlocal_fromDisk" {
		t.Errorf("Status.LocalPassword = %q, want the persisted %q", got, "pmlocal_fromDisk")
	}
}

// TestAPortCollisionIsVisibleNotSilent: when a foreign service holds a datasource's sticky port, the datasource
// used to land in NO map — so `pmon status` printed "no datasources yet", telling the user they had no access
// when the real cause was a local port collision. It must appear with the reason instead.
func TestAPortCollisionIsVisibleNotSilent(t *testing.T) {
	isolate(t)
	// Occupy the port the daemon will assign first.
	blocker, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", state.PortBase()))
	if err != nil {
		t.Skipf("could not occupy the base port: %v", err)
	}
	defer blocker.Close()

	cp := newFakeCP(t, []driver.Endpoint{
		{Name: "acme-mysql", Engine: "mysql", AdvertiseAddr: freePort(t)},
	})
	d := New("test", providers.Builtins())
	if err := d.Login(context.Background(), control.LoginRequest{ControlPlane: cp.URL}, func(control.LoginEvent) {}); err != nil {
		t.Fatalf("Login: %v", err)
	}
	defer d.closeAllListeners()

	s := d.Status()
	if len(s.Datasources) == 0 {
		t.Fatal("a datasource whose port is occupied vanished from Status; the user is told they have no access")
	}
	ds := s.Datasources[0]
	if ds.Brokered {
		t.Error("reports Brokered=true although the bind failed")
	}
	if !strings.Contains(ds.Reason, "in use") {
		t.Errorf("Reason = %q, want it to name the port collision", ds.Reason)
	}
}

// TestSnapshotDoesNotAliasThePortsMap: a bare struct copy shares the map header, so a caller reading Ports off a
// snapshot outside the lock would race with port assignment — with no compiler or race-detector warning until the
// timing happened to line up. Asserted by mutating the snapshot and checking the daemon is untouched.
func TestSnapshotDoesNotAliasThePortsMap(t *testing.T) {
	isolate(t)
	d := New("test", providers.Builtins())
	d.mu.Lock()
	srvOf(&d.cfg).Ports = map[string]int{"acme-mysql": 6100}
	d.mu.Unlock()

	snap := d.snapshot()
	srvOf(&snap).Ports["acme-mysql"] = 9999
	srvOf(&snap).Ports["injected"] = 1234

	d.mu.Lock()
	live := srvOf(&d.cfg).Ports
	d.mu.Unlock()
	if live["acme-mysql"] != 6100 {
		t.Errorf("mutating a snapshot changed the daemon's port map: %d, want 6100 (the map is aliased)", live["acme-mysql"])
	}
	if _, ok := live["injected"]; ok {
		t.Error("a key added to a snapshot appeared in the daemon's map (the map is aliased)")
	}
}

// srvOf returns the default server, creating it if absent.
func srvOf(c *state.Config) *state.Server {
	if c.Servers == nil {
		c.Servers = map[string]*state.Server{}
	}
	if c.Servers[state.DefaultServer] == nil {
		c.Servers[state.DefaultServer] = &state.Server{Ports: map[string]int{}}
	}
	return c.Servers[state.DefaultServer]
}

func ptr[T any](v T) *T { return &v }
