package control

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"

	"github.com/ridi-oss/proxy-monster/pmon/internal/state"
)

// ErrDaemonNotRunning reports that no daemon is listening. Every peer command handles this rather than
// failing: a stopped daemon is a normal state, and the peer offers to start one.
var ErrDaemonNotRunning = errors.New("the pmon daemon is not running")

// Client speaks the control API over the daemon's unix socket.
type Client struct {
	http *http.Client
	// remote is the remote daemon behind a forwarded socket, whose datasources it reports on their ports here.
	remote *RemoteInfo
	// forwarded is a socket ssh forwards: ssh accepts the connection even when nothing listens on the far end,
	// then closes it, so an EOF before any reply means the remote daemon is not running.
	forwarded bool
}

// remote is the remote daemon every client in this process addresses, set by [UseRemote].
var remote *RemoteInfo

// UseRemote points every client this process makes at a remote daemon's forwarded control socket, with its
// datasources reported on their forwarded ports.
func UseRemote(r RemoteInfo) { remote = &r }

// NewRemoteClient is a client of a remote daemon through its forwarded socket, reporting each datasource on its
// port here, or on port 0 while it is not forwarded.
func NewRemoteClient(r RemoteInfo) *Client {
	c := NewClientAt(r.Socket)
	c.remote = &r
	return c
}

// CloseIdle closes the connections the client keeps for reuse; a client used for a while then dropped must call it.
func (c *Client) CloseIdle() { c.http.CloseIdleConnections() }

// NewClientAt is a client of the daemon listening on socket, such as a remote daemon's forwarded socket.
func NewClientAt(socket string) *Client {
	c := clientFor([]string{socket})
	c.forwarded = true
	return c
}

// NewClient dials the socket lazily per request — so a Client constructed while the daemon is down starts
// working the moment one comes up, with no reconstruction.
func NewClient() (*Client, error) {
	if remote != nil {
		return NewRemoteClient(*remote), nil
	}
	return newLocalClient()
}

func newLocalClient() (*Client, error) {
	sockets, err := state.SocketPaths()
	if err != nil {
		return nil, err
	}
	return clientFor(sockets), nil
}

func clientFor(sockets []string) *Client {
	return &Client{http: &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var dialErr error
				for _, socket := range sockets {
					var d net.Dialer
					conn, err := d.DialContext(ctx, "unix", socket)
					if err != nil {
						dialErr = err
						if ctx.Err() != nil || !isDialFailure(err) {
							return nil, err
						}
						continue
					}
					return conn, nil
				}
				return nil, dialErr
			},
		},
	}}
}

// do issues a control request. A dial failure becomes [ErrDaemonNotRunning] so callers branch on one error.
func (c *Client) do(ctx context.Context, method, path string, body any) (*http.Response, error) {
	var rdr io.Reader
	if body != nil {
		buf, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rdr = bytes.NewReader(buf)
	}
	// The host is ignored for a unix socket but must parse, so use a fixed placeholder.
	req, err := http.NewRequestWithContext(ctx, method, "http://pmon"+path, rdr)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		if isDialFailure(err) || (c.forwarded && (errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF))) {
			return nil, ErrDaemonNotRunning
		}
		return nil, err
	}
	if resp.StatusCode >= 300 {
		defer resp.Body.Close()
		var e ErrorResponse
		if json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&e) == nil && e.Error != "" {
			return nil, fmt.Errorf("%s", e.Error)
		}
		if resp.StatusCode == http.StatusNotFound {
			return nil, fmt.Errorf("control API %s: %w", path, ErrUnknownRoute)
		}
		return nil, fmt.Errorf("control API %s: HTTP %d", path, resp.StatusCode)
	}
	return resp, nil
}

// ErrUnknownRoute means the daemon has no such control route: it is an older build than this client.
var ErrUnknownRoute = errors.New("HTTP 404: the running daemon is older than this pmon")

// isDialFailure reports whether err means "nothing is listening on the control socket". It keys on the
// operation being a DIAL rather than on an essno allow-list: a stale non-socket file, a permission problem, or
// any other bind-time oddity must still read as "no daemon" so a peer offers to start one — an essno the list
// happened to omit would otherwise look like a live daemon and block auto-start entirely.
func isDialFailure(err error) bool {
	var opErr *net.OpError
	if errors.As(err, &opErr) && opErr.Op == "dial" {
		return true
	}
	return errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ECONNRESET)
}

// Status fetches the daemon's current state.
func (c *Client) Status(ctx context.Context) (*Status, error) {
	resp, err := c.do(ctx, http.MethodGet, PathStatus, nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var raw json.RawMessage
	if err := json.NewDecoder(resp.Body).Decode(&raw); err != nil {
		return nil, err
	}
	st, err := decodeStatus(raw)
	if err == nil && c.remote != nil {
		st = c.remote.Localize(st)
		for i, ds := range st.Datasources {
			if ds.LocalPort == 0 && ds.Brokered {
				st.Datasources[i].Brokered, st.Datasources[i].Reason = false, "not forwarded to this machine yet"
			}
		}
	}
	return st, err
}

// decodeStatus reads a status, including one from a daemon that predates choosing the default server.
func decodeStatus(raw []byte) (*Status, error) {
	var s Status
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil, err
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) == nil {
		if _, ok := fields["defaultServer"]; !ok {
			s.DefaultServer, s.FixedDefault = "default", true
			for i := range s.Servers {
				s.Servers[i].Default = s.Servers[i].Name == "default"
			}
		}
	}
	return &s, nil
}

// MCPToken asks the daemon for an MCP access token from a server's login.
func (c *Client) MCPToken(ctx context.Context, req MCPTokenRequest) (*MCPToken, error) {
	resp, err := c.do(ctx, http.MethodPost, PathMCPToken, req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var tok MCPToken
	if err := json.NewDecoder(resp.Body).Decode(&tok); err != nil {
		return nil, err
	}
	return &tok, nil
}

// Login runs a device-auth flow in the daemon, calling onEvent for each streamed step. It returns when the
// flow finishes; a "done" event means the daemon is logged in and its brokers are coming up.
func (c *Client) Login(ctx context.Context, req LoginRequest, onEvent func(LoginEvent)) error {
	resp, err := c.do(ctx, http.MethodPost, PathLogin, req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 0, 8192), 1<<20)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var ev LoginEvent
		if err := json.Unmarshal(line, &ev); err != nil {
			continue
		}
		if onEvent != nil {
			onEvent(ev)
		}
		if ev.Kind == "error" {
			return fmt.Errorf("%s", ev.Error)
		}
	}
	return sc.Err()
}

// Logout clears a server's credentials (or every server's) and closes its brokers, leaving the daemon running.
func (c *Client) Logout(ctx context.Context, req LogoutRequest) ([]string, error) {
	resp, err := c.do(ctx, http.MethodPost, PathLogout, req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var res LogoutResult
	_ = json.NewDecoder(resp.Body).Decode(&res)
	return res.NotEndedOnServer, nil
}

// SetServer creates a server or changes its URL.
func (c *Client) SetServer(ctx context.Context, req SetServerRequest) (SetServerResult, error) {
	var res SetServerResult
	resp, err := c.do(ctx, http.MethodPost, PathServerSet, req)
	if err != nil {
		return res, err
	}
	defer resp.Body.Close()
	return res, json.NewDecoder(resp.Body).Decode(&res)
}

// SetDefault makes a server the one a command addresses when it names none.
func (c *Client) SetDefault(ctx context.Context, req SetDefaultRequest) error {
	resp, err := c.do(ctx, http.MethodPost, PathServerDefault, req)
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

// AddRemote saves an SSH target; the daemon then keeps a connection to that machine's daemon.
func (c *Client) AddRemote(ctx context.Context, target string) error {
	resp, err := c.do(ctx, http.MethodPost, PathRemoteAdd, RemoteRequest{Target: target})
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

// StartRemote asks this daemon to start the pmon daemon on a remote it is connected to.
func (c *Client) StartRemote(ctx context.Context, target string) error {
	resp, err := c.do(ctx, http.MethodPost, PathRemoteStart, RemoteRequest{Target: target})
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

// ReconnectRemote asks this daemon to try a remote that is not connected now, instead of after its backoff.
func (c *Client) ReconnectRemote(ctx context.Context, target string) error {
	resp, err := c.do(ctx, http.MethodPost, PathRemoteReconnect, RemoteRequest{Target: target})
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

// RemoveRemote closes a remote's connection and forgets it.
func (c *Client) RemoveRemote(ctx context.Context, target string) error {
	resp, err := c.do(ctx, http.MethodPost, PathRemoteRemove, RemoteRequest{Target: target})
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

// RenameServer renames a server, keeping its login and sticky ports.
func (c *Client) RenameServer(ctx context.Context, req RenameServerRequest) (RenameServerResult, error) {
	var res RenameServerResult
	resp, err := c.do(ctx, http.MethodPost, PathServerRename, req)
	if err != nil {
		return res, err
	}
	defer resp.Body.Close()
	return res, json.NewDecoder(resp.Body).Decode(&res)
}

// SetPAT stores a personal access token on a server.
func (c *Client) SetPAT(ctx context.Context, req SetPATRequest) (SetPATResult, error) {
	var res SetPATResult
	resp, err := c.do(ctx, http.MethodPost, PathServerPAT, req)
	if err != nil {
		return res, err
	}
	defer resp.Body.Close()
	return res, json.NewDecoder(resp.Body).Decode(&res)
}

// UnsetServer logs a server out and deletes it.
func (c *Client) UnsetServer(ctx context.Context, req UnsetServerRequest) ([]string, error) {
	resp, err := c.do(ctx, http.MethodPost, PathServerUnset, req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var res LogoutResult
	_ = json.NewDecoder(resp.Body).Decode(&res)
	return res.NotEndedOnServer, nil
}

// Reload forces an immediate rediscovery instead of waiting for the next cycle.
func (c *Client) Reload(ctx context.Context) error {
	resp, err := c.do(ctx, http.MethodPost, PathReload, nil)
	if err != nil {
		return err
	}
	resp.Body.Close()
	return nil
}

// Shutdown asks the daemon to exit gracefully. The daemon closes the connection as it goes, so a dial/EOF
// error after the request was accepted is success, not failure.
func (c *Client) Shutdown(ctx context.Context) error {
	resp, err := c.do(ctx, http.MethodPost, PathShutdown, nil)
	if err != nil {
		if errors.Is(err, ErrDaemonNotRunning) || errors.Is(err, io.EOF) {
			return nil
		}
		return err
	}
	resp.Body.Close()
	return nil
}

// Events streams daemon state changes until ctx ends or the daemon exits, calling onEvent for each. A
// returning Events means the daemon is gone or shutting down — which is how a peer learns to render "not
// running" without polling.
func (c *Client) Events(ctx context.Context, onEvent func(Event)) error {
	resp, err := c.do(ctx, http.MethodGet, PathEvents, nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 0, 8192), 1<<20)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var ev Event
		if err := json.Unmarshal(line, &ev); err != nil {
			continue
		}
		if onEvent != nil {
			onEvent(ev)
		}
	}
	return sc.Err()
}

// daemonStartTimeout bounds how long a peer waits for a freshly spawned daemon to answer on its socket.
const daemonStartTimeout = 10 * time.Second

// EnsureDaemon returns a client to a live daemon, starting one if none is running. Both peers call this, so
// start-if-needed has exactly one implementation.
//
// It CONNECTS FIRST and only spawns on failure, which is what makes an orphaned daemon (its starting peer
// crashed) get adopted rather than duplicated. A lost spawn race is harmless anyway: the loser fails to take
// the pid lock and exits.
func EnsureDaemon(ctx context.Context) (*Client, error) {
	c, err := NewClient()
	if err != nil {
		return nil, err
	}
	if _, err := c.Status(ctx); err == nil {
		return c, nil
	} else if !errors.Is(err, ErrDaemonNotRunning) {
		return nil, err
	}
	if remote != nil {
		local, err := newLocalClient()
		if err != nil {
			return nil, err
		}
		if err := local.StartRemote(ctx, remote.Target); err != nil {
			return nil, err
		}
	} else if err := StartDaemon(); err != nil {
		return nil, err
	}
	if err := waitForDaemon(ctx, c, daemonStartTimeout); err != nil {
		return nil, err
	}
	return c, nil
}

// Connect returns a client only if a daemon is already listening, without starting one. Used by peers that
// must render a stopped daemon rather than silently start it.
func Connect(ctx context.Context) (*Client, error) {
	c, err := NewClient()
	if err != nil {
		return nil, err
	}
	if _, err := c.Status(ctx); err != nil {
		return nil, err
	}
	return c, nil
}

// daemonBinaryEnv names the pmon binary to run the daemon, overriding the search below.
const daemonBinaryEnv = "PMON_BINARY"

// daemonBinaryName is the binary that understands the `daemon` subcommand.
const daemonBinaryName = "pmon" + exeSuffix

// SelfRunsDaemon is set by the pmon CLI's own main package to declare that THIS binary understands the `daemon`
// subcommand. It is a positive self-identification, not a guess: resolving by filename would break a pmon
// installed under any other name (a release artifact like pmon_0.3.0_darwin_arm64) or reached through a symlink
// (the Homebrew / /usr/local/bin layout), while a peer that is a different program — the menu-bar app — must
// never re-exec itself and launch a second copy of itself instead of a daemon.
var SelfRunsDaemon bool

// DaemonBinary resolves the pmon binary that can run the daemon: this binary when it declares
// [SelfRunsDaemon], else a sibling `pmon` beside it (how the .app bundles the pair), else PATH.
// [daemonBinaryEnv] overrides everything, for a dev loop running an unbundled build.
func DaemonBinary() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("could not locate the %s binary to start the daemon: %w", daemonBinaryName, err)
	}
	return daemonBinaryFrom(exe, os.Getenv(daemonBinaryEnv), SelfRunsDaemon)
}

// daemonBinaryFrom is [DaemonBinary]'s logic over explicit inputs, so the resolution order is testable without
// depending on the test binary's own identity or location.
func daemonBinaryFrom(exe, override string, selfRunsDaemon bool) (string, error) {
	if override != "" {
		if err := executable(override); err != nil {
			return "", fmt.Errorf("%s=%q is not runnable: %w", daemonBinaryEnv, override, err)
		}
		return override, nil
	}
	// This binary, when it says so. Checked BEFORE any filesystem search, so a CLI never prefers an adjacent
	// file over itself — a spawn target chosen by directory adjacency is attacker-influenced if the directory
	// is group- or world-writable.
	if selfRunsDaemon {
		return exe, nil
	}
	// A sibling pmon beside the running binary — how build-app.sh ships the pair inside the .app, so the daemon
	// and the front end cannot skew. Resolve symlinks first so the sibling is looked up next to the REAL file.
	dir := filepath.Dir(exe)
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		dir = filepath.Dir(resolved)
	}
	sibling := filepath.Join(dir, daemonBinaryName)
	if err := executable(sibling); err == nil {
		if err := trustedSpawnTarget(sibling); err != nil {
			return "", fmt.Errorf("refusing to start the daemon from %s: %w", sibling, err)
		}
		return sibling, nil
	}
	// PATH is a last resort. It invites version skew — a bundled tray finding an old pmon from a previous
	// install speaks a different control-API shape — so it is only offered with a clear error when it too fails.
	if p, err := exec.LookPath(daemonBinaryName); err == nil {
		// LookPath only checks for an execute bit — it happily returns a FIFO — so apply the same regularity and
		// ownership checks as the sibling path.
		if err := executable(p); err != nil {
			return "", fmt.Errorf("refusing to start the daemon from %s: %w", p, err)
		}
		if err := trustedSpawnTarget(p); err != nil {
			return "", fmt.Errorf("refusing to start the daemon from %s: %w", p, err)
		}
		return p, nil
	}
	return "", fmt.Errorf("could not find the %s binary to start the daemon: not beside %s, not on PATH (set %s)",
		daemonBinaryName, exe, daemonBinaryEnv)
}

// executable reports whether path is a REGULAR file with an execute bit. Regularity matters: a FIFO, socket, or
// device node with an execute bit would otherwise be accepted as the daemon binary and exec'd, hanging or
// failing opaquely.
func executable(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", path)
	}
	if !runnable(path, info) {
		return fmt.Errorf("%s is not executable", path)
	}
	return nil
}

// trustedSpawnTarget refuses a binary another user could have replaced. A found-by-search spawn target runs with
// this user's privileges and inherits the wire token and the control socket, so a target owned by someone else,
// or replaceable by them, is not safe to exec — installs under a group-writable prefix (a single-admin Mac's
// /usr/local/bin is staff-writable) would otherwise let a planted `pmon` be launched.
//
// The DIRECTORY is checked as well as the file, because on Unix the permission to unlink and replace a file comes
// from its parent directory, not from the file: a 0755 binary we own inside a 0777 directory is still swappable
// by anyone, so a file-only check would assert a trust it does not establish.
func trustedSpawnTarget(path string) error {
	if err := trustedPathComponent(path, "it"); err != nil {
		return err
	}
	return trustedPathComponent(filepath.Dir(path), "its directory")
}

// StartDaemon spawns a DETACHED daemon and returns once it is launched (not once it is ready — see
// [waitForDaemon]). Detached is required, not incidental: the peer that starts the daemon exits immediately
// (a CLI command returns; a tray may be quit), and the daemon must outlive it. So process-tree death is never
// the stop mechanism — stopping is always an explicit [Client.Shutdown].
func StartDaemon() error {
	exe, err := DaemonBinary()
	if err != nil {
		return err
	}
	cmd := exec.Command(exe, "daemon")
	// Send output to a log file rather than /dev/null so a startup failure is diagnosable.
	if logPath, e := state.LogPath(); e == nil {
		if _, e := state.EnsureDir(); e == nil {
			if lf, e := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600); e == nil {
				cmd.Stdout, cmd.Stderr = lf, lf
				defer lf.Close()
			}
		}
	}
	started, err := startDetached(cmd)
	if err != nil {
		return fmt.Errorf("could not start the daemon: %w", err)
	}
	return started.Process.Release() // detach; the daemon owns its own lifetime + pid lock
}

// waitForDaemon polls the socket until the daemon answers or the timeout expires.
func waitForDaemon(ctx context.Context, c *Client, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		if _, err := c.Status(ctx); err == nil {
			return nil
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if time.Now().After(deadline) {
			logHint := ""
			if p, e := state.LogPath(); e == nil {
				logHint = fmt.Sprintf(" (see %s)", p)
			}
			return fmt.Errorf("the daemon did not come up within %s%s", timeout, logHint)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// StopDaemon stops a running daemon, falling back to SIGTERM when the control socket is unreachable but the
// pid lock shows a daemon alive (a wedged or half-crashed daemon still has to be stoppable).
func StopDaemon(ctx context.Context) error {
	c, err := NewClient()
	if err != nil {
		return err
	}
	if remote != nil {
		if err := c.Shutdown(ctx); err != nil {
			return err
		}
		return waitForRemoteExit(ctx, c, 10*time.Second)
	}
	if err := c.Shutdown(ctx); err == nil {
		return waitForExit(ctx, 10*time.Second)
	}
	if !state.DaemonRunning() {
		return ErrDaemonNotRunning
	}
	pid := state.DaemonPid()
	if pid <= 0 {
		return fmt.Errorf("a daemon is running but its pid is unreadable; stop it by hand")
	}
	if err := terminate(pid); err != nil {
		return fmt.Errorf("could not signal the daemon (pid %d): %w", pid, err)
	}
	return waitForExit(ctx, 10*time.Second)
}

// waitForRemoteExit waits until a remote daemon stops answering; its pid lock is on the other machine.
func waitForRemoteExit(ctx context.Context, c *Client, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		if _, err := c.Status(ctx); errors.Is(err, ErrDaemonNotRunning) {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("the daemon on %s did not stop within %s", remote.Target, timeout)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// waitForExit waits for the pid lock to free, which is the daemon's true exit (the socket may linger).
func waitForExit(ctx context.Context, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for state.DaemonRunning() {
		if err := ctx.Err(); err != nil {
			return err
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("the daemon did not exit within %s", timeout)
		}
		time.Sleep(50 * time.Millisecond)
	}
	return nil
}
