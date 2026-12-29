package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/alecthomas/kong"
	"golang.org/x/term"

	"github.com/ridi-oss/proxy-monster/pmon/control"
	"github.com/ridi-oss/proxy-monster/pmon/internal/login"
	"github.com/ridi-oss/proxy-monster/pmon/internal/state"
)

// loginCmd authenticates through the daemon's control socket: the DAEMON runs the device-auth flow and streams
// its steps back, so the CLI and the menu-bar app share one implementation and two concurrent logins cannot
// race into two device flows. It starts the daemon if none is running, and the brokers open as soon as the
// login lands — there is no separate step to begin serving.
type loginCmd struct {
	Server string    `arg:"" optional:"" help:"Server to log in to (default: the default server; with --url, the server at that URL, else the name it advertises)."`
	URL    string    `help:"Set the server's control-plane URL first (as 'pmon server set' does)."`
	Token  tokenFlag `help:"Instead of logging in, store a personal access token created in the console, read from stdin or asked for without echo. 'pmon mcp' uses it when there is no login; databases still need one."`
	TTL    *int      `help:"Requested token lifetime in seconds (default 12h; the server clamps it)."`
	Scopes *string   `help:"Comma-separated scopes to grant instead of the default mcp:read,mcp:query. Available: mcp:read, mcp:query, mcp:approvals:write, mcp:datasources:write, mcp:policies:write, mcp:identity:write, mcp:tokens."`
}

// tokenFlag is --token, a switch. kong's own bool flag quotes a value it cannot parse back in its error, which
// for a `--token=<token>` that refusePATArgs does not recognize would print the secret.
type tokenFlag bool

func (f *tokenFlag) Decode(ctx *kong.DecodeContext) error {
	if ctx.Scan.Peek().Type == kong.FlagValueToken {
		ctx.Scan.Pop()
		return patOnCommandLine()
	}
	*f = true
	return nil
}

func (tokenFlag) IsBool() bool { return true }

func patOnCommandLine() error {
	return errors.New("a personal access token does not go on the command line, where shell history keeps it: revoke this one in the console, then pipe a new one to `" + self + " login --token`, or let it ask")
}

// parseScopes splits a --scopes value. Absent means the server's default; present but empty is an error.
func parseScopes(raw *string) ([]string, error) {
	if raw == nil {
		return nil, nil
	}
	var out []string
	for _, s := range strings.Split(*raw, ",") {
		if s = strings.TrimSpace(s); s != "" && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("--scopes needs at least one scope, e.g. --scopes mcp:read,mcp:query")
	}
	return out, nil
}

func (c *loginCmd) Run() error {
	if c.Token {
		return c.storeToken()
	}
	scopes, err := parseScopes(c.Scopes)
	if err != nil {
		return err
	}
	ctx := context.Background()
	client, err := control.EnsureDaemon(ctx)
	if err != nil {
		return err
	}

	req := control.LoginRequest{Server: c.Server, ControlPlane: c.URL, Scopes: scopes}
	if c.TTL != nil {
		req.TTLSeconds = *c.TTL
	}
	if req.TTLSeconds <= 0 {
		req.TTLSeconds = login.DefaultTTL
	}

	// A daemon reporting no version opens its own browser. Asked here rather than in the prompt
	// callback, which the poll loop waits on.
	daemonOpensItsOwn := false
	if s, err := client.Status(ctx); err == nil {
		if err := requireCurrentDaemon(s); err != nil {
			return err
		}
		if c.URL != "" {
			if err := requireNamingDaemon(s, c.Server); err != nil {
				return err
			}
		}
		daemonOpensItsOwn = s.Version == ""
	}
	server := c.Server
	if err := client.Login(ctx, req, func(ev control.LoginEvent) {
		switch ev.Kind {
		case "prompt":
			if !daemonOpensItsOwn && ev.VerificationURIComplete != "" {
				_ = openBrowser(ev.VerificationURIComplete)
			}
			fmt.Printf("\nTo finish logging in, open this URL in your browser:\n\n    %s\n", ev.VerificationURI)
			if ev.UserCode != "" {
				fmt.Printf("\nand enter this code when asked: %s\n", ev.UserCode)
			}
			fmt.Println("\nWaiting for you to finish logging in…")
		case "done":
			server = cmp.Or(ev.Server, server, state.DefaultServer)
			fmt.Printf("logged in as %s — token expires %s\n", ev.Principal, ev.ExpiresAt)
			if len(ev.Scopes) > 0 {
				fmt.Printf("scopes: %s\n", strings.Join(ev.Scopes, " "))
			}
			if ev.ElevatedUntil != "" {
				fmt.Printf("%s expire %s\n", strings.Join(elevatedScopes(ev.Scopes), " "), expiryLine(ev.ElevatedUntil))
			}
			if ev.ReplacedNotEndedOnServer {
				fmt.Fprintf(os.Stderr, "warning: could not end the previous %q login on the server; it stays valid there until its TTL ends\n", server)
			}
		}
	}); err != nil {
		return fmt.Errorf("login failed: %w", err)
	}

	s, err := client.Status(ctx)
	if err != nil {
		return err
	}
	warnVersionSkew(s)
	fmt.Printf("%d datasource(s) brokered from %q — `"+self+" status` for the list, `%s` for a connection string\n",
		brokeredCount(s, server), server, showHint(server, server == s.DefaultServer))
	return nil
}

// storeToken is `pmon login --token`: it hands the token to the daemon, which keeps it beside the login.
func (c *loginCmd) storeToken() error {
	if c.TTL != nil || c.Scopes != nil {
		return errors.New("--token takes no --ttl or --scopes: a personal access token's lifetime and scopes were set when it was created")
	}
	pat, err := readPAT()
	if err != nil {
		return err
	}
	ctx := context.Background()
	client, err := control.EnsureDaemon(ctx)
	if err != nil {
		return err
	}
	s, err := client.Status(ctx)
	if err != nil {
		return err
	}
	if err := requireCurrentDaemon(s); err != nil {
		return err
	}
	if c.URL != "" {
		if err := requireNamingDaemon(s, c.Server); err != nil {
			return err
		}
	}
	res, err := client.SetPAT(ctx, control.SetPATRequest{Server: c.Server, ControlPlane: c.URL, Token: pat})
	if errors.Is(err, control.ErrUnknownRoute) {
		return errors.New("the running daemon predates `" + self + " login --token` — run `" + self + " restart`")
	}
	if err != nil {
		return err
	}
	s, err = client.Status(ctx)
	if err != nil {
		return err
	}
	isDefault := res.Server == s.DefaultServer
	fmt.Printf("stored a personal access token for %q — `%s` uses it whenever there is no login; databases still need `%s`\n",
		res.Server, mcpHint(res.Server, isDefault), loginHint(res.Server, isDefault))
	return nil
}

// patInputLimit is the most readPAT takes from a pipe; a token is far shorter.
const patInputLimit = 4096

// readPAT reads a personal access token from stdin, asking for it without echo when stdin is a terminal.
func readPAT() (string, error) {
	var raw []byte
	var err error
	if fd := int(os.Stdin.Fd()); term.IsTerminal(fd) {
		fmt.Fprint(os.Stderr, "Personal access token: ")
		raw, err = term.ReadPassword(fd)
		fmt.Fprintln(os.Stderr)
	} else {
		raw, err = io.ReadAll(io.LimitReader(os.Stdin, patInputLimit+1))
	}
	if err != nil {
		return "", fmt.Errorf("could not read the token: %w", err)
	}
	if len(raw) > patInputLimit {
		return "", fmt.Errorf("that is not a personal access token: the input is over %d bytes", patInputLimit)
	}
	pat := strings.TrimSpace(string(raw))
	if err := control.ValidPAT(pat); err != nil {
		return "", err
	}
	return pat, nil
}

// patLoginHint is the command that stores a personal access token for server; the default server needs no name.
func patLoginHint(server string, isDefault bool) string {
	if isDefault {
		return self + " login --token"
	}
	return self + " login --token " + server
}

// mcpHint is the command that relays to server's MCP endpoint; the default server needs no name.
func mcpHint(server string, isDefault bool) string {
	if isDefault {
		return self + " mcp"
	}
	return self + " mcp " + server
}
