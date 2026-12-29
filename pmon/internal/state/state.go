// Package state owns pmon's on-disk state: the config file, the paths derived from it, and the pid lock
// that makes the daemon single-instance. The DAEMON is the sole writer of the config — the CLI and the tray
// reach the daemon over its control socket and never write state themselves.
package state

import (
	"cmp"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Config is pmon's persisted state, written by the daemon and read back on its next start. Stored 0600 in
// the user config dir. A keychain backend belongs here later.
type Config struct {
	// LocalPassword is a stable loopback DB password generated once and shared by every server, so a saved
	// client connection uses one never-changing password while the daemon rotates wire tokens upstream.
	LocalPassword string `json:"localPassword"`
	// Servers maps a server name to its control plane and login.
	Servers map[string]*Server `json:"servers"`
	// Default names the server a command addresses when it names none. It may name no configured server,
	// such as after that server is deleted; a command that needs it then says so.
	Default string `json:"default"`
	// Remotes are the SSH targets whose pmon daemons this daemon keeps a connection to.
	Remotes []string `json:"remotes,omitempty"`
	// RemotePorts is the sticky loopback port of each remote datasource, by SSH target, then "server/datasource".
	RemotePorts map[string]map[string]int `json:"remotePorts,omitempty"`
}

// Server is one control plane pmon logs in to.
type Server struct {
	// ID tells a server apart from an earlier one of the same name, so a login or discovery that started
	// against a deleted server cannot land on its replacement.
	ID           string `json:"id"`
	ControlPlane string `json:"controlPlane"`
	Principal    string `json:"principal"`
	// Token is the wire token the daemon injects upstream. Each login rewrites it; the daemon swaps it in
	// without restarting, so in-flight sessions keep flowing under the fresh token.
	Token     string `json:"token"`
	ExpiresAt string `json:"expiresAt"`
	// IssuedAt is when the current wire token was stored, so the renewal loop can size its lead time against the
	// token's OWN lifetime. Without it a fixed lead would put any token shorter than that lead permanently past
	// its renewal threshold (the control plane clamps TTL to a 60s floor).
	IssuedAt string `json:"issuedAt"`
	// SessionExpiresAt is when the device-auth session window closes, past which a silent renewal is no
	// longer possible and a fresh login is required.
	SessionExpiresAt string `json:"sessionExpiresAt"`
	// RenewalToken is the daemon's bearer for POST /auth/session/renew within the session window. Minted
	// once at device-auth completion and returned only there (the control plane persists only its hash).
	RenewalToken string `json:"renewalToken"`
	// Scopes is what the login granted. Those beyond mcp:read and mcp:query last until ElevatedUntil.
	Scopes        []string `json:"scopes,omitempty"`
	ElevatedUntil string   `json:"elevatedUntil,omitempty"`
	// PAT is a personal access token created in the console, which `pmon mcp` sends to this control plane's
	// /mcp when there is no live login. It reaches no database, so it does not make the server logged in.
	PAT string `json:"pat,omitempty"`
	// Ports is the STICKY datasource-name -> local loopback port map, persisted so a datasource keeps the
	// same port across daemon restarts. Unique across every server.
	Ports map[string]int `json:"ports"`
}

// DefaultServer is the name a server gets when nothing else names it, and the default server of a config
// written before Config.Default existed.
const DefaultServer = "default"

var serverNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)

// ValidServerName reports whether name can name a server.
func ValidServerName(name string) error {
	if !serverNamePattern.MatchString(name) {
		return fmt.Errorf("invalid server name %q: use lowercase letters, digits, '.', '_' or '-'", name)
	}
	return nil
}

// legacyConfig is the single-server config shape, which loads as [DefaultServer].
type legacyConfig struct {
	Server
	LocalPassword string `json:"localPassword"`
}

// DefaultPortBase is the low end of the loopback port range handed out per datasource. Chosen high to avoid
// clashing with common local services; an assignment, once made, is sticky in [Config.Ports].
const DefaultPortBase = 6100

// portBaseEnv overrides [PortBase]. Needed whenever two pmon daemons run on one machine — parallel dev
// worktrees, or a test alongside a real daemon — because a separate config dir isolates their STATE but not
// their loopback ports, and the second daemon would fight the first for 6100+.
const portBaseEnv = "PMON_PORT_BASE"

// PortBase is the low end of the loopback port range, honoring [portBaseEnv]. An unparseable or out-of-range
// value falls back to [DefaultPortBase] rather than failing: a bad env var must not stop the daemon brokering.
func PortBase() int {
	if v := os.Getenv(portBaseEnv); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n < 65536 {
			return n
		}
	}
	return DefaultPortBase
}

// localPasswordBytes is the entropy of the generated sticky loopback password (base64url, no padding).
const localPasswordBytes = 24

// dirEnv overrides the config directory. Set it to run several independent pmon instances on one machine
// (parallel dev worktrees), or to keep a test off the real user config dir.
const dirEnv = "PMON_CONFIG_DIR"

// Dir is the directory holding pmon's config, pid lock, and daemon log.
func Dir() (string, error) {
	if d := os.Getenv(dirEnv); d != "" {
		return d, nil
	}
	base, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "proxy-monster"), nil
}

// EnsureDir creates the state directory private to this user, and tightens a pre-existing one that is not.
func EnsureDir() (string, error) {
	d, err := Dir()
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(d, 0o700); err != nil {
		return "", err
	}
	info, err := os.Stat(d)
	if err != nil {
		return "", err
	}
	if err := makePrivate(d, info, false); err != nil {
		return "", err
	}
	return d, nil
}

func pathIn(name string) (string, error) {
	d, err := Dir()
	if err != nil {
		return "", err
	}
	return filepath.Join(d, name), nil
}

// Path is the config file. ConfigName is exported so a directory watcher can filter to it.
func Path() (string, error) { return pathIn(ConfigName) }

// ConfigName is the config file's base name. A watcher must watch the DIRECTORY and filter on this: [Save]
// renames a fresh temp file into place, so the config inode is replaced on every write and a watch on the
// file itself would go deaf after the first save.
const ConfigName = "config.json"

// maxSocketPath is the shortest sun_path limit across the platforms pmon targets (104 on darwin/BSD, 108 on
// Linux), minus room for the NUL. A bind past it fails with EINVAL, so the path is checked, never assumed.
const maxSocketPath = 100

func SocketPath() (string, error) { return socketPathAt(socketRoot()) }

// SocketPaths returns the canonical path followed by paths used by released peers.
func SocketPaths() ([]string, error) {
	canonical, err := SocketPath()
	if err != nil {
		return nil, err
	}
	legacy, err := legacySocketPath()
	if err != nil {
		return []string{canonical}, nil
	}
	if sameSocketPath(canonical, legacy) {
		return []string{canonical}, nil
	}
	return []string{canonical, legacy}, nil
}

func sameSocketPath(a, b string) bool {
	if a == b {
		return true
	}
	if filepath.Base(a) != filepath.Base(b) {
		return false
	}
	aDir, err := os.Stat(filepath.Dir(a))
	if err != nil {
		return false
	}
	bDir, err := os.Stat(filepath.Dir(b))
	return err == nil && os.SameFile(aDir, bDir)
}

func socketPathAt(root string) (string, error) {
	dir, err := Dir()
	if err != nil {
		return "", err
	}
	dir, err = filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	short, err := socketDirAt(root, os.Getuid())
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(dir))
	p := filepath.Join(short, fmt.Sprintf("pmon-%s.sock", hex.EncodeToString(sum[:8])))
	if len(p) > maxSocketPath {
		return "", fmt.Errorf("no control-socket path fits the %d-byte limit (tried %q)", maxSocketPath, p)
	}
	return p, nil
}

// RemotePaths are the SSH control socket and the forwarded pmon control socket for an SSH target, beside this
// daemon's own socket so they share its private folder and its length limit.
func RemotePaths(target string) (ctl, sock string, err error) {
	own, err := SocketPath()
	if err != nil {
		return "", "", err
	}
	sum := sha256.Sum256([]byte(target))
	base := strings.TrimSuffix(own, ".sock") + "-r" + hex.EncodeToString(sum[:4])
	return base + ".ctl", base + ".sock", nil
}

func legacySocketPath() (string, error) {
	p, err := pathIn("daemon.sock")
	if err != nil {
		return "", err
	}
	if len(p) <= maxSocketPath {
		return p, nil
	}
	dir, err := Dir()
	if err != nil {
		return "", err
	}
	short, err := socketDirAt(os.TempDir(), os.Getuid())
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(dir))
	p = filepath.Join(short, fmt.Sprintf("pmon-%s.sock", hex.EncodeToString(sum[:8])))
	if len(p) > maxSocketPath {
		return "", fmt.Errorf("no compatible control-socket path fits the %d-byte limit (tried %q)", maxSocketPath, p)
	}
	return p, nil
}

// Socket directories must be owned by the current user, private to it, and not symlinks.
func socketDirAt(root string, wantUID int) (string, error) {
	d := filepath.Join(root, socketDirName())
	if err := os.MkdirAll(d, 0o700); err != nil {
		return "", err
	}
	info, err := os.Lstat(d)
	if err != nil {
		return "", err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("control-socket directory %s is a symlink; refusing to use it", d)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("control-socket directory %s is not a directory", d)
	}
	if err := ownedBy(d, info, wantUID); err != nil {
		return "", fmt.Errorf("control-socket directory %s: %w; refusing to use it", d, err)
	}
	if err := makePrivate(d, info, true); err != nil {
		return "", err
	}
	return d, nil
}

// PidPath is the flock-held pid file that makes the daemon single-instance.
func PidPath() (string, error) { return pathIn("daemon.pid") }

// LogPath is where a detached daemon's output goes, so a startup failure is diagnosable rather than silent.
func LogPath() (string, error) { return pathIn("daemon.log") }

// Update runs a read-modify-write under an exclusive file lock. The daemon is the only writer today, but the
// lock still guards its own concurrent writers (a login stamping the token while discovery assigns a sticky
// port) — the atomic rename in [Save] prevents torn reads, not lost updates.
func Update(mutate func(*Config) error) error {
	dir, err := EnsureDir()
	if err != nil {
		return err
	}
	lf, err := os.OpenFile(filepath.Join(dir, ConfigName+".lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lf.Close()
	if err := lockFile(lf, true); err != nil {
		return err
	}
	defer unlockFile(lf)

	// Start fresh ONLY when there is genuinely no config yet. Treating every load error as "no config" would let
	// corrupt JSON or a transient read error silently overwrite the principal, tokens, sticky loopback password,
	// and port assignments — destroying exactly the state that keeps saved client connections working.
	cfg, err := Load()
	if errors.Is(err, os.ErrNotExist) {
		cfg = &Config{Servers: map[string]*Server{}}
	} else if err != nil {
		return fmt.Errorf("refusing to overwrite an unreadable config (fix or remove it): %w", err)
	}
	if err := mutate(cfg); err != nil {
		return err
	}
	return Save(cfg)
}

// Load reads the config. A missing file is an error: "no state yet" is a legitimate condition the daemon
// starts up in, so callers treat it as not-logged-in rather than fatal.
func Load() (*Config, error) {
	p, err := Path()
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	return parse(data)
}

func parse(data []byte) (*Config, error) {
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(data, &probe); err != nil {
		return nil, err
	}
	c := &Config{}
	if _, ok := probe["default"]; !ok {
		c.Default = DefaultServer
	}
	if _, ok := probe["servers"]; ok {
		if err := json.Unmarshal(data, c); err != nil {
			return nil, err
		}
	} else {
		var legacy legacyConfig
		if err := json.Unmarshal(data, &legacy); err != nil {
			return nil, err
		}
		c.LocalPassword = legacy.LocalPassword
		if legacy.ControlPlane != "" || len(legacy.Ports) > 0 {
			srv := legacy.Server
			c.Servers = map[string]*Server{DefaultServer: &srv}
		}
	}
	if c.Servers == nil {
		c.Servers = map[string]*Server{}
	}
	for name, srv := range c.Servers {
		if srv == nil {
			return nil, fmt.Errorf("server %q is null", name)
		}
		if srv.ID == "" {
			srv.ID = NewServerID()
		}
		if srv.Ports == nil {
			srv.Ports = map[string]int{}
		}
	}
	return c, nil
}

// NewServerID returns a random server ID.
func NewServerID() string {
	raw := make([]byte, 8)
	_, _ = rand.Read(raw)
	return hex.EncodeToString(raw)
}

// SameSession reports whether b is still the logged-in session a was read from.
func SameSession(a, b *Server) bool {
	return a != nil && b.LoggedIn() && a.ID == b.ID && a.ControlPlane == b.ControlPlane && a.RenewalToken == b.RenewalToken
}

// Save atomically replaces the config file.
func Save(c *Config) error {
	dir, err := EnsureDir()
	if err != nil {
		return err
	}
	p := filepath.Join(dir, ConfigName)
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	// Write to a fresh temp file in the SAME directory (required for an atomic rename) and rename it into
	// place, rather than WriteFile-then-chmod: os.CreateTemp always creates at 0600, so the token + renewal
	// secret are never written into a world-readable inode even momentarily (WriteFile's mode only applies on
	// create, so overwriting a pre-existing 0644 file would leave the secret world-readable until a
	// separate chmod ran).
	tmp, err := os.CreateTemp(dir, "config-*.json.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath) // no-op once the rename below succeeds
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return rename(tmpPath, p)
}

// LoggedIn reports whether the server carries credentials the daemon can broker with.
func (s *Server) LoggedIn() bool {
	return s != nil && s.Token != "" && s.ControlPlane != ""
}

// ClearLogin drops the credentials, the personal access token included, keeping the control plane and the
// sticky ports.
func (s *Server) ClearLogin() {
	s.Principal, s.Token, s.ExpiresAt, s.IssuedAt, s.SessionExpiresAt, s.RenewalToken = "", "", "", "", "", ""
	s.Scopes, s.ElevatedUntil, s.PAT = nil, "", ""
}

// Resolve is name, or the default server when name is empty.
func (c Config) Resolve(name string) string { return cmp.Or(name, c.Default) }

// Clone returns a deep copy, so a caller can read it outside the daemon's lock.
func (c *Config) Clone() Config {
	out := Config{LocalPassword: c.LocalPassword, Servers: make(map[string]*Server, len(c.Servers)), Default: c.Default,
		Remotes: slices.Clone(c.Remotes), RemotePorts: make(map[string]map[string]int, len(c.RemotePorts))}
	for target, ports := range c.RemotePorts {
		out.RemotePorts[target] = maps.Clone(ports)
	}
	for name, srv := range c.Servers {
		dup := *srv
		dup.Ports = maps.Clone(srv.Ports)
		dup.Scopes = slices.Clone(srv.Scopes)
		if dup.Ports == nil {
			dup.Ports = map[string]int{}
		}
		out.Servers[name] = &dup
	}
	return out
}

// EnsureLocalPassword generates the sticky loopback password once and persists it into c, returning it. A
// caller that already has one keeps it (never rotates), so saved client connections stay valid.
func (c *Config) EnsureLocalPassword() (string, error) {
	if c.LocalPassword != "" {
		return c.LocalPassword, nil
	}
	raw := make([]byte, localPasswordBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	c.LocalPassword = "pmlocal_" + base64.RawURLEncoding.EncodeToString(raw)
	return c.LocalPassword, nil
}

// AssignPort returns the sticky loopback port for a server's datasource, allocating (and recording in
// [Server.Ports]) the lowest port at or above [PortBase] no server uses on first sight. The server must exist.
func (c *Config) AssignPort(server, name string) int {
	srv := c.Servers[server]
	if srv.Ports == nil {
		srv.Ports = map[string]int{}
	}
	if p, ok := srv.Ports[name]; ok {
		return p
	}
	port := c.freePort()
	srv.Ports[name] = port
	return port
}

// AssignRemotePort is AssignPort for a remote's datasource, from the same ports.
func (c *Config) AssignRemotePort(target, server, datasource string) int {
	key := server + "/" + datasource
	if c.RemotePorts == nil {
		c.RemotePorts = map[string]map[string]int{}
	}
	if c.RemotePorts[target] == nil {
		c.RemotePorts[target] = map[string]int{}
	}
	if p, ok := c.RemotePorts[target][key]; ok {
		return p
	}
	port := c.freePort()
	c.RemotePorts[target][key] = port
	return port
}

// freePort is the lowest port at or above [PortBase] no server or remote datasource holds.
func (c *Config) freePort() int {
	used := map[int]bool{}
	for _, s := range c.Servers {
		for _, p := range s.Ports {
			used[p] = true
		}
	}
	for _, ports := range c.RemotePorts {
		for _, p := range ports {
			used[p] = true
		}
	}
	port := PortBase()
	for used[port] {
		port++
	}
	return port
}

// LoggedIn reports whether any server is logged in.
func (c *Config) LoggedIn() bool {
	for _, srv := range c.Servers {
		if srv.LoggedIn() {
			return true
		}
	}
	return false
}
