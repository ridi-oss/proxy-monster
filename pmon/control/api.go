// Package control is the daemon's local control API and the client both peers use to drive it. The CLI and
// the tray are SYMMETRIC peers over this API: neither is privileged, both can start and stop the daemon, and
// both work when it is down. All state and logic live in the daemon; a peer holds none.
//
// Transport is a Unix socket under a per-user 0700 directory, so only the same OS user can connect.
package control

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"unicode"

	"github.com/ridi-oss/proxy-monster/pmon/driver"
)

// Status is the daemon's whole observable state, and the only thing a peer formats. Live listener facts come
// from the daemon's own maps, never from the sticky port map on disk — a revoked datasource keeps its port
// assignment but stops being brokered, so counting the config would over-report.
type Status struct {
	// LoggedIn reports whether any server is logged in.
	LoggedIn bool `json:"loggedIn"`
	// StartedAt is the daemon's start time (RFC3339), so a peer can show an uptime.
	StartedAt string `json:"startedAt"`
	// Version is the daemon's build, which a peer compares against its own: the daemon keeps running
	// when the binary on disk is replaced.
	Version string `json:"version,omitempty"`
	// LocalPassword is the sticky loopback password a peer puts in the connection strings it hands out. It
	// travels only over the 0700 control socket, which is the same trust boundary that lets a peer start a
	// login at all.
	LocalPassword string `json:"localPassword"`
	// Servers is every configured server, sorted by name.
	Servers []ServerInfo `json:"servers"`
	// DefaultServer is the server a command addresses when it names none; it may name no configured server.
	DefaultServer string `json:"defaultServer"`
	// FixedDefault is set by Client.Status for a daemon that predates choosing the default: its default is
	// always "default", and it reads a request naming no server as that one.
	FixedDefault bool `json:"-"`
	// Datasources is every datasource across all servers, sorted by server then name.
	Datasources []Datasource `json:"datasources"`
	// Remotes are the remote daemons this daemon keeps an SSH connection to.
	Remotes []RemoteInfo `json:"remotes,omitempty"`
}

// ServerInfo is one configured control plane and its login.
type ServerInfo struct {
	Name         string `json:"name"`
	Default      bool   `json:"default,omitempty"`
	ControlPlane string `json:"controlPlane"`
	// ServerVersion and InstanceName are the server's release and instance name from its /api/instance;
	// empty for a server older than that route or not reached yet.
	ServerVersion    string `json:"serverVersion,omitempty"`
	InstanceName     string `json:"instanceName,omitempty"`
	Principal        string `json:"principal,omitempty"`
	LoggedIn         bool   `json:"loggedIn"`
	ExpiresAt        string `json:"expiresAt,omitempty"`
	SessionExpiresAt string `json:"sessionExpiresAt,omitempty"`
	// Scopes beyond mcp:read and mcp:query last until ElevatedUntil.
	Scopes        []string `json:"scopes,omitempty"`
	ElevatedUntil string   `json:"elevatedUntil,omitempty"`
	// PAT reports a stored personal access token, which `pmon mcp` uses while there is no live login. It does
	// not set LoggedIn: a PAT reaches no database.
	PAT bool `json:"pat,omitempty"`
	// ReauthRequired is set once renewal has been refused: the session window closed, so brokering keeps
	// working only until the wire token expires and the user must log in again.
	ReauthRequired bool `json:"reauthRequired"`
	// LastDiscoveryError is the most recent discovery failure, cleared on the next success. A peer surfaces
	// it instead of silently showing an empty datasource list.
	LastDiscoveryError string `json:"lastDiscoveryError,omitempty"`
}

// Datasource is one brokered datasource as the daemon currently sees it.
type Datasource struct {
	// Server names the server the datasource was discovered from.
	Server         string                 `json:"server"`
	Name           string                 `json:"name"`
	Engine         string                 `json:"engine"`
	ConnectionInfo *driver.ConnectionInfo `json:"connectionInfo,omitempty"`
	// LocalPort is the sticky loopback port a client connects to; 0 when this datasource has no listener.
	LocalPort int `json:"localPort"`
	// AdvertiseAddr is the proxy address the broker currently dials.
	AdvertiseAddr string `json:"advertiseAddr"`
	// TLSVerified reports whether the upstream hop verifies the proxy against a control-plane-advertised
	// certificate chain (rather than falling back to system trust, or running plaintext).
	TLSVerified bool `json:"tlsVerified"`
	// WireTLS reports whether the proxy serves TLS at all. Distinct from TLSVerified: an operator may serve a
	// publicly-trusted certificate and publish no chain, which is encrypted-and-verified against system trust.
	// Only WireTLS false is plaintext.
	WireTLS bool `json:"wireTls"`
	// Brokered is false for a datasource discovered but not fronted (no advertised address, or an engine the
	// broker does not speak yet).
	Brokered bool `json:"brokered"`
	// Reason explains a false Brokered, for a peer to show in place of a connection string.
	Reason string `json:"reason,omitempty"`
	// LiveConns is the number of client connections currently open through this broker.
	LiveConns int `json:"liveConns"`
}

type datasource Datasource

// MarshalJSON also writes dbName, and UnmarshalJSON reads it, so a peer and a daemon from before the
// database property still agree on the database.
func (d Datasource) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		datasource
		DbName string `json:"dbName,omitempty"`
	}{datasource(d), d.ConnectionInfo.Property("database")})
}

func (d *Datasource) UnmarshalJSON(data []byte) error {
	var v struct {
		datasource
		DbName string `json:"dbName"`
	}
	if err := json.Unmarshal(data, &v); err != nil {
		return err
	}
	*d = Datasource(v.datasource)
	d.ConnectionInfo = d.ConnectionInfo.WithLegacyDatabase(v.DbName)
	return nil
}

// TotalLiveConns is how many client connections are open across every broker — what a stop/quit confirmation
// warns about before dropping them.
func (s *Status) TotalLiveConns() int {
	n := 0
	for _, ds := range s.Datasources {
		n += ds.LiveConns
	}
	return n
}

// ServerLiveConns is how many client connections are open through the named server's brokers.
func (s *Status) ServerLiveConns(server string) int {
	n := 0
	for _, ds := range s.Datasources {
		if ds.Server == server {
			n += ds.LiveConns
		}
	}
	return n
}

// Server returns the named server, or nil.
func (s Status) Server(name string) *ServerInfo {
	for i := range s.Servers {
		if s.Servers[i].Name == name {
			return &s.Servers[i]
		}
	}
	return nil
}

// Outdated reports a daemon from before multi-server support: it reports a login but no servers. The daemon
// outlives an upgrade of the binary on disk, so this is a normal state until `pmon restart`.
func (s *Status) Outdated() bool {
	return s.LoggedIn && len(s.LoggedInServers()) == 0
}

// LoggedInServers returns the servers that are logged in.
func (s *Status) LoggedInServers() []ServerInfo {
	var out []ServerInfo
	for _, srv := range s.Servers {
		if srv.LoggedIn {
			out = append(out, srv)
		}
	}
	return out
}

// RemoteInfo is one remote daemon reached over SSH. Socket is its control socket forwarded to this machine, which
// a peer talks to like a local daemon's; it is set only while State is RemoteConnected or RemoteNoDaemon.
type RemoteInfo struct {
	Target string      `json:"target"` // the ssh target, also its name: "devbox", "dana@devbox.example"
	State  RemoteState `json:"state"`
	// Error is ssh's or the remote shell's last word: "ssh: connect to host devbox port 22: Connection refused".
	Error    string    `json:"error,omitempty"`
	Socket   string    `json:"socket,omitempty"` // "/tmp/pmon-501/pmon-9a631b7f1a34259a-r49960de5.sock"
	Forwards []Forward `json:"forwards,omitempty"`
}

// Forward is one remote datasource on a loopback port here: {"server": "acme", "datasource": "orders", "port": 6103}.
type Forward struct {
	Server     string `json:"server"`
	Datasource string `json:"datasource"`
	Port       int    `json:"port"`
}

// Port is a remote datasource's loopback port here, or 0 while it is not forwarded.
func (r RemoteInfo) Port(server, datasource string) int {
	for _, f := range r.Forwards {
		if f.Server == server && f.Datasource == datasource {
			return f.Port
		}
	}
	return 0
}

// Localize is a remote daemon's status with each datasource on its port here: the remote's own port means
// nothing on this machine.
func (r RemoteInfo) Localize(s *Status) *Status {
	out := *s
	out.Datasources = slices.Clone(s.Datasources)
	for i, ds := range out.Datasources {
		out.Datasources[i].LocalPort = r.Port(ds.Server, ds.Name)
	}
	return &out
}

// RemoteState is where a remote's connection stands.
type RemoteState string

const (
	RemoteConnecting RemoteState = "connecting"
	RemoteConnected  RemoteState = "connected"
	// RemoteNoDaemon is a working connection to a remote whose pmon daemon is not running.
	RemoteNoDaemon RemoteState = "no-daemon"
	// RemoteNoPmon is a remote whose daemon could not be started: no pmon on its PATH or in Proxy Monster Desktop.
	// A running daemon needs no pmon there; only starting one does.
	RemoteNoPmon RemoteState = "no-pmon"
	RemoteDown   RemoteState = "down"
)

// ValidTarget reports whether target can be an SSH target: not empty, not an ssh option, and free of what a shell
// or a format string would read.
func ValidTarget(target string) bool {
	return target != "" && !strings.HasPrefix(target, "-") && !strings.ContainsAny(target, " \t\n'\"\\%`$;|&<>")
}

// RemoteRequest names a remote by its SSH target: {"target": "devbox"}.
type RemoteRequest struct {
	Target string `json:"target"`
}

// LoginRequest asks the daemon to run a device-auth flow against Server ([state.DefaultServer] when empty). A
// non-empty ControlPlane first sets the server's URL, as [SetServerRequest] does.
type LoginRequest struct {
	Server       string `json:"server,omitempty"`
	ControlPlane string `json:"controlPlane,omitempty"`
	TTLSeconds   int    `json:"ttlSeconds,omitempty"`
	// Scopes replaces the server's default scopes when non-empty.
	Scopes []string `json:"scopes,omitempty"`
}

// MCPTokenRequest asks for an MCP access token from Server's login ([state.DefaultServer] when empty).
type MCPTokenRequest struct {
	Server string `json:"server,omitempty"`
}

// MCPToken is a short-lived MCP access token for URL, minted from the server's login.
type MCPToken struct {
	URL       string `json:"url"`
	Token     string `json:"token"`
	ExpiresAt string `json:"expiresAt"`
	Scope     string `json:"scope"`
	// PAT reports that Token is the server's personal access token rather than one minted from a login.
	PAT bool `json:"pat,omitempty"`
}

// PATPrefix starts every personal access token.
const PATPrefix = "pmp_"

// ValidPAT refuses what cannot be a personal access token, without repeating it back.
func ValidPAT(token string) error {
	if !strings.HasPrefix(token, PATPrefix) || len(token) == len(PATPrefix) || strings.ContainsFunc(token, unicode.IsSpace) {
		return fmt.Errorf("that is not a personal access token: one is a single word starting with %s, created in the console", PATPrefix)
	}
	return nil
}

// SetPATRequest stores a personal access token on Server ([state.DefaultServer] when empty), leaving its login
// alone. A non-empty ControlPlane first sets the server's URL, as [SetServerRequest] does.
type SetPATRequest struct {
	Server       string `json:"server,omitempty"`
	ControlPlane string `json:"controlPlane,omitempty"`
	Token        string `json:"token"`
}

// SetPATResult names the server the token was stored on, which a request naming none leaves to the daemon.
type SetPATResult struct {
	Server string `json:"server"`
}

// LogoutResult is the daemon's state plus the servers whose control-plane logout failed.
type LogoutResult struct {
	Status
	NotEndedOnServer []string `json:"notEndedOnServer,omitempty"`
}

// LogoutRequest clears one server's login ([state.DefaultServer] when empty), or every server's with All.
type LogoutRequest struct {
	Server string `json:"server,omitempty"`
	All    bool   `json:"all,omitempty"`
}

// SetServerRequest creates a server or changes its URL. Changing the URL of a logged-in server logs it out.
type SetServerRequest struct {
	Name         string `json:"name"`
	ControlPlane string `json:"controlPlane"`
}

// SetServerResult says what [SetServerRequest] changed.
type SetServerResult struct {
	// Name is the server set, which a request naming none leaves to the daemon; Default reports whether it
	// is the default server afterwards.
	Name             string `json:"name,omitempty"`
	Default          bool   `json:"default,omitempty"`
	Created          bool   `json:"created"`
	Changed          bool   `json:"changed"`
	LoggedOut        bool   `json:"loggedOut"`
	NotEndedOnServer bool   `json:"notEndedOnServer,omitempty"`
}

// UnsetServerRequest deletes a server, logging it out first.
type UnsetServerRequest struct {
	Name string `json:"name"`
}

// RenameServerRequest renames server Name (the default server when empty) to To, or to the name the server
// advertises when To is empty.
type RenameServerRequest struct {
	Name string `json:"name"`
	To   string `json:"to"`
}

// RenameServerResult is the rename made.
type RenameServerResult struct {
	Name string `json:"name"`
	To   string `json:"to"`
}

// SetDefaultRequest makes Name the server a command addresses when it names none.
type SetDefaultRequest struct {
	Name string `json:"name"`
}

// LoginEvent is one step of a login, streamed as newline-delimited JSON so a peer can show the verification
// prompt the moment it exists rather than after the flow completes.
type LoginEvent struct {
	// Kind is "prompt" (open this URL), "done" (logged in), or "error".
	Kind string `json:"kind"`
	// Prompt fields, set when Kind == "prompt".
	VerificationURI string `json:"verificationUri,omitempty"`
	// VerificationURIComplete carries the code, so an opened page prefills it. A peer opens this one
	// and prints the plain one, so a user following the printed link types the code themselves.
	VerificationURIComplete string `json:"verificationUriComplete,omitempty"`
	UserCode                string `json:"userCode,omitempty"`
	// Done fields, set when Kind == "done". Server is the server logged in to, which a request naming none
	// leaves to the daemon.
	Server                   string   `json:"server,omitempty"`
	Principal                string   `json:"principal,omitempty"`
	ExpiresAt                string   `json:"expiresAt,omitempty"`
	Scopes                   []string `json:"scopes,omitempty"`
	ElevatedUntil            string   `json:"elevatedUntil,omitempty"`
	ReplacedNotEndedOnServer bool     `json:"replacedNotEndedOnServer,omitempty"`
	// Error, set when Kind == "error".
	Error string `json:"error,omitempty"`
}

// Event is a daemon state change, streamed on /events. A peer redraws on any of them; the payload is
// advisory, and /status is always the authority.
type Event struct {
	// Kind is "status" (something in Status changed), "reauth" (a login is needed), or "shutdown".
	Kind    string  `json:"kind"`
	Status  *Status `json:"status,omitempty"`
	Message string  `json:"message,omitempty"`
}

// ErrorResponse is a control-API error body.
type ErrorResponse struct {
	Error string `json:"error"`
}

// Route paths on the control socket.
const (
	PathStatus          = "/status"
	PathLogin           = "/login"
	PathLogout          = "/logout"
	PathServerSet       = "/servers/set"
	PathServerUnset     = "/servers/unset"
	PathServerDefault   = "/servers/default"
	PathServerRename    = "/servers/rename"
	PathServerPAT       = "/servers/pat"
	PathReload          = "/reload"
	PathShutdown        = "/shutdown"
	PathEvents          = "/events"
	PathMCPToken        = "/mcp-token"
	PathRemoteAdd       = "/remotes/add"
	PathRemoteRemove    = "/remotes/remove"
	PathRemoteStart     = "/remotes/start"
	PathRemoteReconnect = "/remotes/reconnect"
)
