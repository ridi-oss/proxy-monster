package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/alecthomas/kong"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"

	"github.com/ridi-oss/proxy-monster/cpgo/internal/dbtest"
	"github.com/ridi-oss/proxy-monster/cpgo/routes/workload"
	"github.com/ridi-oss/proxy-monster/cpgo/session"
)

// The test binary doubles as the Kotlin child: cp-go starts it with CPGO_FAKE_CHILD set.
func TestMain(m *testing.M) {
	if os.Getenv("CPGO_FAKE_CHILD") == "1" {
		fakeChild()
		return
	}
	os.Exit(m.Run())
}

func fakeChild() {
	bind := os.Getenv("PM_BIND_HOST")
	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, _ *http.Request) {})
	mux.HandleFunc("/env", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"bind":    bind,
			"trusted": os.Getenv("PM_TRUSTED_PROXIES"),
			"xff":     r.Header.Get("X-Forwarded-For"),
			"bridge":  os.Getenv("PM_CP_GO_GRPC_ADDR"),
			"key":     os.Getenv("PM_GITHUB_APP_PRIVATE_KEY"),
			"token":   os.Getenv("PM_CP_INTERNAL_TOKEN"),
			"dbUser":  os.Getenv("PM_DB_USER"),
		})
	})
	mux.HandleFunc("/exit", func(http.ResponseWriter, *http.Request) { os.Exit(3) })
	httpLn, err := net.Listen("tcp", net.JoinHostPort(bind, os.Getenv("PM_HTTP_PORT")))
	if err != nil {
		os.Exit(10)
	}
	grpcLn, err := net.Listen("tcp", net.JoinHostPort(bind, os.Getenv("PM_GRPC_PORT")))
	if err != nil {
		os.Exit(11)
	}
	gs := grpc.NewServer()
	healthpb.RegisterHealthServer(gs, health.NewServer())
	go func() { _ = gs.Serve(grpcLn) }()
	go func() { _ = http.Serve(httpLn, mux) }()
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM)
	<-sig
	if out := os.Getenv("CPGO_FAKE_CHILD_CALL_ON_TERM"); out != "" {
		// A draining control plane keeps working for a while; call once cp-go's own shutdown is under way.
		time.Sleep(500 * time.Millisecond)
		_ = os.WriteFile(out, []byte(callBridge()), 0o600)
	}
	os.Exit(0)
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func startFront(t *testing.T, opts ...func(*config)) (config, context.CancelFunc, <-chan int) {
	t.Helper()
	t.Setenv("CPGO_FAKE_CHILD", "1")
	t.Setenv("PM_TRUSTED_PROXIES", "10.9.9.9")
	st := dbtest.Open(t)
	t.Setenv("PM_SESSION_SECRET", dbtest.Secret)
	// freePort releases its port before run binds it, so another process can take it in between; run then
	// exits before serving, and a fresh set of ports is the fix.
	for attempt := 1; ; attempt++ {
		cfg := parseConfig(t)
		cfg.HTTPPort, cfg.GRPCPort, cfg.BindHost = freePort(t), freePort(t), "127.0.0.1"
		cfg.Child, cfg.ChildHTTPPort, cfg.ChildGRPCPort = os.Args[0], freePort(t), freePort(t)
		cfg.StartTimeout = 30 * time.Second
		cfg.DBURL, cfg.DBUser, cfg.DBPassword = st.JDBCURL, st.User, st.Password
		for _, o := range opts {
			o(&cfg)
		}
		cfg, err := settle(cfg)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan int, 1)
		go func() { done <- run(ctx, cfg) }()
		if serving(cfg.HTTPPort, done) {
			return cfg, cancel, done
		}
		cancel()
		if attempt == 3 {
			t.Fatal("cp-go never served")
		}
	}
}

// serving waits for /health on port, and reports false if run returned first or 30s passed.
func serving(port int, done <-chan int) bool {
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-done:
			return false
		default:
		}
		if resp, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d/health", port)); err == nil {
			_ = resp.Body.Close()
			return true
		}
		time.Sleep(100 * time.Millisecond)
	}
	return false
}

func TestRunForwardsToChildOnLoopback(t *testing.T) {
	cfg, cancel, done := startFront(t)

	resp, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d/env", cfg.HTTPPort))
	if err != nil {
		t.Fatal(err)
	}
	var env map[string]string
	_ = json.NewDecoder(resp.Body).Decode(&env)
	_ = resp.Body.Close()
	if env["bind"] != "127.0.0.1" || env["trusted"] != "127.0.0.1" || env["xff"] != "127.0.0.1" || env["dbUser"] != cfg.DBUser {
		t.Fatalf("child saw %v", env)
	}

	if resp, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d/api/query-history", cfg.HTTPPort)); err != nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("Go route without a session: %v %v", resp, err)
	}
	req, _ := http.NewRequest(http.MethodPost, fmt.Sprintf("http://127.0.0.1:%d/mcp", cfg.HTTPPort), nil)
	req.Header.Set("Authorization", "Bearer pmp_unknown")
	if resp, err := http.DefaultClient.Do(req); err != nil || resp.StatusCode != http.StatusUnauthorized || resp.Header.Get("WWW-Authenticate") != `Bearer error="invalid_token"` {
		t.Fatalf("/mcp with an unknown personal access token: %v %v", resp, err)
	}

	cc, err := grpc.NewClient(fmt.Sprintf("127.0.0.1:%d", cfg.GRPCPort), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer cc.Close()
	ctx, cancelCall := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancelCall()
	hr, err := healthpb.NewHealthClient(cc).Check(ctx, &healthpb.HealthCheckRequest{})
	if err != nil || hr.GetStatus() != healthpb.HealthCheckResponse_SERVING {
		t.Fatalf("health via gRPC: %v %v", hr, err)
	}

	cancel()
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("exit code %d after shutdown", code)
		}
	case <-time.After(40 * time.Second):
		t.Fatal("run did not return after shutdown")
	}
}

func TestRunExitsWhenChildDies(t *testing.T) {
	cfg, cancel, done := startFront(t)
	defer cancel()
	_, _ = http.Get(fmt.Sprintf("http://127.0.0.1:%d/exit", cfg.HTTPPort))
	select {
	case code := <-done:
		if code != 3 {
			t.Fatalf("exit code %d, want the child's 3", code)
		}
	case <-time.After(40 * time.Second):
		t.Fatal("run did not return after the child died")
	}
}

// sharedEnv is every setting cp-go shares with the Kotlin child, set to a value other than its default.
var sharedEnv = map[string]string{
	"PM_DB_URL": "jdbc:postgresql://db.example/pm", "PM_DB_USER": "pm-user", "PM_DB_PASSWORD": "pm-password",
	"PM_SESSION_SECRET": "a-session-secret-of-at-least-32-chars", "PM_SECRET_TOKEN": "secret-token", "PM_AUTH_DEBUG": "false",
	"PM_MCP_RESOURCE": "https://pm.example.com/mcp", "PM_INSTANCE_NAME": "pm", "PM_WEB_ORIGIN": "https://web.example.com", "PM_RESULT_KEY": "result-key",
	"PM_ELEVATED_SCOPE_TTL": "1800", "PM_OAUTH_ACCESS_TTL": "300", "PM_OAUTH_REFRESH_TTL": "7200", "PM_OAUTH_DEBUG_AUTO_CONSENT": "false", "PM_SESSION_WINDOW": "3h",
	"PM_WEB_SESSION_ABSOLUTE": "4h", "PM_WEB_SESSION_IDLE": "10m", "PM_WEB_SESSION_SLIDE": "1m",
	"PM_WEB_SESSION_IDLE_WARN_LEAD": "30", "PM_WEB_SESSION_ABSOLUTE_WARN_LEAD": "2m", "PM_WEB_SESSION_HEARTBEAT": "45",
	"PM_OIDC_ISSUER": "https://idp.example.com", "PM_OIDC_CLIENT_ID": "client", "PM_OIDC_CLIENT_SECRET": "client-secret",
	"PM_OIDC_REDIRECT_URI": "https://pm.example.com/auth/oidc/callback", "PM_OIDC_SCOPES": "openid email",
	"PM_OIDC_GROUP_MAP": "idp-admins=system:admin", "PM_OIDC_GROUP_PREFIX": "okta-", "PM_OIDC_USER_ATTRIBUTES": "department",
	"PM_IDP_RECHECK_INTERVAL": "60", "PM_GITHUB_APP_ID": "7", "PM_GITHUB_API_URL": "https://ghe.example.com/api/v3",
	"PM_CI_OIDC_ISSUERS": "github=https://token.actions.githubusercontent.com", "PM_CI_OIDC_AUDIENCE": "proxy-monster",
}

func parseConfig(t *testing.T, args ...string) config {
	t.Helper()
	var cfg config
	k, err := kong.New(&cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.Parse(args); err != nil {
		t.Fatal(err)
	}
	return cfg
}

func sorted(env []string) string {
	slices.Sort(env)
	return strings.Join(env, "\n")
}

func TestTheChildGetsEverySharedSettingGoParsed(t *testing.T) {
	var want []string
	for k, v := range sharedEnv {
		t.Setenv(k, v)
		want = append(want, k+"="+v)
	}
	cfg := parseConfig(t)
	if got := sorted(cfg.kotlinEnv()); got != sorted(want) {
		t.Fatalf("child env:\n%s\nwant:\n%s", got, sorted(want))
	}

	s, err := sessionSettings(cfg)
	if err != nil {
		t.Fatal(err)
	}
	wantSession := session.Settings{
		Secret: "a-session-secret-of-at-least-32-chars", Secure: true, ResultKey: true, WebOrigin: "https://web.example.com",
		OIDCEnabled: true, MCPResource: "https://pm.example.com/mcp", ElevatedScopeTTL: 1800, MCPAccessTTL: 300, MCPRefreshTTL: 7200,
		SessionWindowSeconds: 3 * 3600, AbsoluteSeconds: 4 * 3600, IdleSeconds: 600, SlideSeconds: 60,
		IdleWarnLeadSeconds: 30, AbsoluteWarnLeadSeconds: 120, HeartbeatSeconds: 45,
	}
	if !reflect.DeepEqual(s, wantSession) {
		t.Errorf("session settings %+v, want %+v", s, wantSession)
	}
	o, err := oidcSettings(cfg)
	if err != nil || o == nil {
		t.Fatalf("oidc settings %v %v", o, err)
	}
	if o.Issuer != "https://idp.example.com" || o.ClientID != "client" || o.ClientSecret != "client-secret" ||
		o.RedirectURI != "https://pm.example.com/auth/oidc/callback" || o.Scopes != "openid email" || o.RecheckInterval != time.Minute ||
		strings.Join(o.Groups.Resolve([]string{"idp-admins", "okta-eng"}), ",") != "system:admin,eng" {
		t.Errorf("oidc settings %+v", o)
	}
	if cfg.OIDCUserAttributes != "department" || cfg.GitHub.AppID != "7" || cfg.GitHub.APIURL != "https://ghe.example.com/api/v3" {
		t.Errorf("config %+v", cfg)
	}
}

func TestTheChildGetsGosDefaultsAndFlags(t *testing.T) {
	for k := range sharedEnv {
		t.Setenv(k, "")
		_ = os.Unsetenv(k)
	}
	t.Setenv("PM_DB_USER", "from-env")
	cfg := parseConfig(t, "--db-url=jdbc:postgresql://flag/pm", "--no-auth-debug")
	want := []string{
		"PM_DB_URL=jdbc:postgresql://flag/pm", "PM_DB_USER=from-env", "PM_DB_PASSWORD=proxymonster",
		"PM_SESSION_SECRET=dev-insecure-session-secret-change-me", "PM_AUTH_DEBUG=false",
		"PM_MCP_RESOURCE=http://127.0.0.1:8080/mcp", "PM_ELEVATED_SCOPE_TTL=3600", "PM_OAUTH_ACCESS_TTL=600",
		"PM_OAUTH_REFRESH_TTL=21600", "PM_OAUTH_DEBUG_AUTO_CONSENT=true",
		"PM_SESSION_WINDOW=7200", "PM_WEB_SESSION_ABSOLUTE=7200", "PM_WEB_SESSION_IDLE=900", "PM_WEB_SESSION_SLIDE=120",
		"PM_WEB_SESSION_IDLE_WARN_LEAD=60", "PM_WEB_SESSION_ABSOLUTE_WARN_LEAD=300", "PM_WEB_SESSION_HEARTBEAT=90",
		"PM_OIDC_SCOPES=openid profile email groups offline_access", "PM_IDP_RECHECK_INTERVAL=300",
		"PM_GITHUB_API_URL=https://api.github.com",
	}
	if got := sorted(cfg.kotlinEnv()); got != sorted(want) {
		t.Fatalf("child env:\n%s\nwant:\n%s", got, sorted(want))
	}
	if o, err := oidcSettings(cfg); err != nil || o != nil {
		t.Fatalf("oidc with no settings: %v %v", o, err)
	}
}

func TestSettleRefusesBadSettings(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{nil, ""},
		{[]string{"--web-url=ftp://web"}, "PM_WEB_URL must be an http(s) URL"},
		{[]string{"--attach"}, "PM_CP_ATTACH needs PM_CP_INTERNAL_TOKEN"},
		{[]string{"--web-idle=soon"}, "PM_WEB_SESSION_IDLE"},
		{[]string{"--idp-recheck-interval=0"}, "PM_IDP_RECHECK_INTERVAL"},
		{[]string{"--result-key=not-base64"}, "PM_RESULT_KEY"},
		{[]string{"--ci-oidc-issuers=GitHub=https://ci.example.com"}, "PM_CI_OIDC_ISSUERS entry"},
		{[]string{"--ci-oidc-issuers=github=http://ci.example.com", "--no-auth-debug"}, "HTTPS issuer URI"},
		{[]string{"--ci-oidc-issuers=github=http://127.0.0.1:1"}, ""},
	} {
		_, err := settle(parseConfig(t, tc.args...))
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("%v: %v", tc.args, err)
		case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
			t.Errorf("%v: got %v, want %q", tc.args, err, tc.want)
		}
	}
}

func TestSettleDefaultsTheCIAudienceToTheOrigin(t *testing.T) {
	cfg, err := settle(parseConfig(t, "--ci-oidc-issuers=github=https://ci.example.com", "--mcp-resource=https://PM.example.com:8443/mcp"))
	if err != nil {
		t.Fatal(err)
	}
	if want := []workload.Issuer{{Name: "github", URL: "https://ci.example.com", Audience: "https://pm.example.com:8443"}}; !slices.Equal(cfg.CI, want) {
		t.Errorf("issuers %+v, want %+v", cfg.CI, want)
	}
}

func TestParsePATSettings(t *testing.T) {
	cfg, err := settle(parseConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	if s := cfg.Session; s.PATScopes != nil || s.PATMaxTTL != 30*24*3600 || s.PATTailnetOwner {
		t.Errorf("defaults: scopes %v, max ttl %d, tailnet owner %v", s.PATScopes, s.PATMaxTTL, s.PATTailnetOwner)
	}

	t.Setenv("PM_PAT_SCOPES", " mcp:read,,mcp:query,mcp:read")
	t.Setenv("PM_PAT_MAX_TTL", "1h30m")
	if cfg, err = settle(parseConfig(t)); err != nil {
		t.Fatal(err)
	}
	if s := cfg.Session; !slices.Equal(s.PATScopes, []string{"mcp:query", "mcp:read"}) || s.PATMaxTTL != 5400 {
		t.Errorf("from env: scopes %v, max ttl %d", s.PATScopes, s.PATMaxTTL)
	}
}

// PM_PAT_TAILNET_OWNER is on by default but takes effect only in tailnet mode.
func TestPATTailnetOwnerNeedsTailnetMode(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want bool
	}{
		{nil, false},
		{[]string{"--pat-tailnet-owner"}, false},
		{[]string{"--tailnet-auth-key=k"}, true},
		{[]string{"--no-pat-tailnet-owner", "--tailnet-auth-key=k"}, false},
	} {
		cfg, err := settle(parseConfig(t, tc.args...))
		if err != nil || cfg.Session.PATTailnetOwner != tc.want {
			t.Errorf("%v: tailnet owner %v %v, want %v", tc.args, cfg.Session.PATTailnetOwner, err, tc.want)
		}
	}

	t.Setenv("PM_PAT_TAILNET_OWNER", "false")
	t.Setenv("PM_TAILNET_AUTH_KEY", "k")
	if cfg, err := settle(parseConfig(t)); err != nil || cfg.Session.PATTailnetOwner {
		t.Errorf("PM_PAT_TAILNET_OWNER=false in tailnet mode: tailnet owner %v %v", cfg.Session.PATTailnetOwner, err)
	}
}

func TestParseRefusesBadPATSettings(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"--pat-scopes=mcp:read,mcp:tokens", "--pat-max-ttl=60"}, ""},
		{[]string{"--pat-scopes=wire"}, `PM_PAT_SCOPES: unknown scope "wire"`},
		{[]string{"--pat-scopes=mcp:read,mcp:admin"}, `PM_PAT_SCOPES: unknown scope "mcp:admin"`},
		{[]string{"--pat-max-ttl=59s"}, "PM_PAT_MAX_TTL must be at least 60s"},
		{[]string{"--pat-max-ttl=soon"}, "PM_PAT_MAX_TTL: invalid duration"},
	} {
		_, err := settle(parseConfig(t, tc.args...))
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("%v: %v", tc.args, err)
		case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
			t.Errorf("%v: got %v, want %q", tc.args, err, tc.want)
		}
	}
}

func TestParseRefusesBadTailnetSettings(t *testing.T) {
	var cfg config
	k, err := kong.New(&cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.Parse([]string{"--tailnet-service=console", "--tailnet-auth-key=k"}); err == nil || !strings.Contains(err.Error(), "must start with svc:") {
		t.Fatalf("got %v", err)
	}
}
