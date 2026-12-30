package routetest

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ridi-oss/proxy-monster/cpgo/api"
	"github.com/ridi-oss/proxy-monster/cpgo/authz"
	"github.com/ridi-oss/proxy-monster/cpgo/bridge"
	"github.com/ridi-oss/proxy-monster/cpgo/front"
	"github.com/ridi-oss/proxy-monster/cpgo/internal/dbtest"
	"github.com/ridi-oss/proxy-monster/cpgo/routes"
	"github.com/ridi-oss/proxy-monster/cpgo/routes/oauth"
	"github.com/ridi-oss/proxy-monster/cpgo/routes/oidc"
	"github.com/ridi-oss/proxy-monster/cpgo/routes/tokens"
	"github.com/ridi-oss/proxy-monster/cpgo/routes/workload"
	"github.com/ridi-oss/proxy-monster/cpgo/session"
)

type Env struct {
	St        dbtest.Store
	Srv       *httptest.Server
	Forwarded []string
	// ForwardedAuth is each forwarded request's Authorization header.
	ForwardedAuth []string
	Authz         fakeAuthz
}

// fakeAuthz allows what allow lists and records every decision asked for.
type fakeAuthz struct {
	Allow     map[string]bool
	Asked     []string
	Resources []bridge.Resource
	Scopes    []bridge.Scope
	Changed   int
	// Notified is each request-notified signal, as "id:event", or "id:event:principal" when it names one.
	Notified []string
	// Ended is each principal Kotlin was told had its web sessions ended.
	Ended []string
	// Attached is what ProxiesAttached answers; Deleted is each datasource Kotlin was told was deleted.
	Attached, Deleted []string
	// AtSignal, when set, records what another connection sees each time PoliciesChanged runs.
	AtSignal func() string
	Seen     []string
}

// Validate rejects any source containing BAD, standing in for Kotlin's Cedar validator.
func (f *fakeAuthz) Validate(_ context.Context, src string) ([]string, error) {
	if strings.Contains(src, "BAD") {
		return []string{"unrecognized action `BAD`"}, nil
	}
	return nil, nil
}

// SchemaText is the real schema's, since it decides nothing.
func (f *fakeAuthz) SchemaText(srcs []string) string {
	s, err := authz.NewSchema(nil)
	if err != nil {
		panic(err)
	}
	return s.TextFor(srcs)
}

func (f *fakeAuthz) ProxiesAttached(context.Context) ([]string, error) { return f.Attached, nil }

func (f *fakeAuthz) DatasourceDeleted(_ context.Context, name string) error {
	f.Deleted = append(f.Deleted, name)
	return nil
}

func (f *fakeAuthz) SessionsEnded(_ context.Context, p string) error {
	f.Ended = append(f.Ended, p)
	return nil
}

func (f *fakeAuthz) RequestNotified(_ context.Context, id int64, event, principal string) error {
	n := fmt.Sprintf("%d:%s", id, event)
	if principal != "" {
		n += ":" + principal
	}
	f.Notified = append(f.Notified, n)
	return nil
}

func (f *fakeAuthz) PoliciesChanged(context.Context) error {
	f.Changed++
	if f.AtSignal != nil {
		f.Seen = append(f.Seen, f.AtSignal())
	}
	return nil
}

func (f *fakeAuthz) Authorize(_ context.Context, principal, action string, resource bridge.Resource, ip string) (bool, string, error) {
	key := principal + " " + action + " " + resource.Type + ":" + resource.Principal
	f.Asked = append(f.Asked, key+" @"+ip)
	f.Resources = append(f.Resources, resource)
	if f.Allow[key] {
		return true, "", nil
	}
	return false, "no permit for " + action, nil
}

func (f *fakeAuthz) AuthorizeIn(ctx context.Context, principal, action string, resource bridge.Resource, ip string, s bridge.Scope) (bool, string, error) {
	f.Scopes = append(f.Scopes, s)
	return f.Authorize(ctx, principal, action, resource, ip)
}

func (f *fakeAuthz) MayRequest(_ context.Context, principal string, id int64, ip string) (bool, error) {
	key := fmt.Sprintf("%s task.request %d", principal, id)
	f.Asked = append(f.Asked, key+" @"+ip)
	return f.Allow[key], nil
}

func (f *fakeAuthz) MayConnect(_ context.Context, principal string, ids []int64, ip string) ([]bool, error) {
	out := make([]bool, len(ids))
	for i, id := range ids {
		key := fmt.Sprintf("%s datasource.connect %d", principal, id)
		f.Asked = append(f.Asked, key+" @"+ip)
		out[i] = f.Allow[key]
	}
	return out, nil
}

func (f *fakeAuthz) AuthorizeEach(ctx context.Context, principal, action string, resources []bridge.Resource, ip string) ([]bool, error) {
	out := make([]bool, len(resources))
	for i, r := range resources {
		out[i], _, _ = f.Authorize(ctx, principal, action, r, ip)
	}
	return out, nil
}

func Setup(t *testing.T) *Env { return SetupConfig(t, Config{}) }

type Config struct {
	// Cedar decides with cedar-go over the stored policies instead of the fake; PoliciesChanged still reaches the fake.
	Cedar bool
	// Edges is PM_TRUSTED_PROXIES; "127.0.0.1" makes the test client a trusted edge.
	Edges []string
	// AuthDebugOff turns the debug login off.
	AuthDebugOff bool
	// Login is the OIDC login the routes serve; the zero value is OIDC not configured.
	Login oidc.Login
	// Settings replaces dbtest.Settings.
	Settings *session.Settings
	// Clients resolves OAuth client metadata documents; nil fetches them over HTTPS.
	Clients oauth.Resolver
	// Workload verifies CI OIDC tokens; nil is the exchange not configured.
	Workload *workload.Verifier
	// Owners names tailnet device owners for the /mcp swap under Settings.PATTailnetOwner.
	Owners tokens.Owners
}

func SetupConfig(t *testing.T, c Config) *Env {
	t.Helper()
	e := &Env{St: dbtest.Open(t)}
	var decider api.Authorizer = &e.Authz
	if c.Cedar {
		schema, err := authz.NewSchema(nil)
		if err != nil {
			t.Fatal(err)
		}
		decider = authz.NewDecider(e.St.Pool, schema)
	}
	forward := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.Forwarded = append(e.Forwarded, r.Method+" "+r.URL.Path)
		e.ForwardedAuth = append(e.ForwardedAuth, r.Header.Get("Authorization"))
		w.WriteHeader(http.StatusTeapot)
	})
	settings := dbtest.Settings()
	if c.Settings != nil {
		settings = *c.Settings
	}
	if c.AuthDebugOff {
		settings.AuthDebug = false
	}
	clients := c.Clients
	if clients == nil {
		clients = oauth.HTTPResolver{AllowSpecialUse: settings.AuthDebug}
	}
	mux := http.NewServeMux()
	edges := front.ParseTrustedEdges(c.Edges)
	routes.Register(mux, e.St.Pool, api.Gate{
		Sessions:  session.NewResolver(e.St.Pool, settings),
		Edges:     edges,
		AuthDebug: settings.AuthDebug,
		Authz:     decider,
		Kotlin:    &e.Authz,
	}, c.Login, clients, c.Workload)
	e.Srv = httptest.NewServer(tokens.MCP(front.Route(mux, forward), e.St.Pool, settings, edges, c.Owners))
	t.Cleanup(e.Srv.Close)
	return e
}

func (e *Env) Do(t *testing.T, method, path, body string, cookies []*http.Cookie) (int, string) {
	t.Helper()
	return e.DoHeader(t, method, path, body, cookies)
}

// DoHeader is Do with header name, value pairs set on the request.
func (e *Env) DoHeader(t *testing.T, method, path, body string, cookies []*http.Cookie, header ...string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(method, e.Srv.URL+path, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	for i := 0; i+1 < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, strings.TrimSpace(string(b))
}

func (e *Env) EndedReason(t *testing.T, key string) string {
	t.Helper()
	var reason *string
	if err := e.St.Pool.QueryRow(context.Background(), `SELECT ended_reason FROM principal_session WHERE session_key = $1`, key).Scan(&reason); err != nil {
		t.Fatal(err)
	}
	if reason == nil {
		return ""
	}
	return *reason
}

func (e *Env) Exec(t *testing.T, sql string, args ...any) {
	t.Helper()
	if _, err := e.St.Pool.Exec(context.Background(), sql, args...); err != nil {
		t.Fatal(err)
	}
}

func (e *Env) Count(t *testing.T, sql string, args ...any) int {
	t.Helper()
	var n int
	if err := e.St.Pool.QueryRow(context.Background(), sql, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}
