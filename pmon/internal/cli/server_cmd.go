package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"text/tabwriter"

	"github.com/ridi-oss/proxy-monster/pmon/control"
)

// serverCmd manages the control planes pmon logs in to. A command that names no server addresses the default one.
type serverCmd struct {
	Set     serverSetCmd     `cmd:"" help:"Create a server or change its URL (logs it out if the URL changes)."`
	Unset   serverUnsetCmd   `cmd:"" help:"Log a server out and delete it."`
	Default serverDefaultCmd `cmd:"" help:"Print the default server, or make another one the default."`
	Rename  serverRenameCmd  `cmd:"" help:"Rename a server, to the name it advertises unless given one."`
	List    serverListCmd    `cmd:"" default:"withargs" help:"List the servers."`
}

type serverSetCmd struct {
	Name string `arg:"" optional:"" help:"Server name (default: the server at this URL, else the name the server advertises)."`
	URL  string `required:"" help:"Control-plane base URL."`
}

func (c *serverSetCmd) Run() error {
	ctx := context.Background()
	client, err := control.EnsureDaemon(ctx)
	if err != nil {
		return err
	}
	s, err := client.Status(ctx)
	if err != nil {
		return err
	}
	if err := requireNamingDaemon(s, c.Name); err != nil {
		return err
	}
	res, err := client.SetServer(ctx, control.SetServerRequest{Name: c.Name, ControlPlane: c.URL})
	if err != nil {
		return err
	}
	if res.Name == "" { // a daemon that predates reporting it; requireNamingDaemon made sure c.Name is set
		res.Name, res.Default = c.Name, c.Name == s.DefaultServer
	}
	if res.NotEndedOnServer {
		warnNotEnded(res.Name)
	}
	if res.Changed {
		warnPATForgotten(s, res.Name)
	}
	hint := loginHint(res.Name, res.Default)
	switch {
	case res.Created:
		fmt.Printf("server %q set to %s — run `%s` to log in\n", res.Name, c.URL, hint)
	case res.LoggedOut:
		fmt.Printf("server %q moved to %s and logged out — run `%s` to log in\n", res.Name, c.URL, hint)
	case res.Changed:
		fmt.Printf("server %q set to %s\n", res.Name, c.URL)
	default:
		fmt.Printf("server %q is already %s\n", res.Name, c.URL)
	}
	return nil
}

type serverUnsetCmd struct {
	Name  string `arg:"" optional:"" help:"Server name (default: the default server)."`
	Force bool   `short:"f" help:"Delete without asking, even with connections open."`
}

func (c *serverUnsetCmd) Run() error {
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
	name, err := serverOrDefault(s, c.Name)
	if err != nil {
		return err
	}
	if !c.Force && !confirmDrop(s.ServerLiveConns(name), "Delete the server anyway?") {
		fmt.Printf("left server %q in place\n", name)
		return nil
	}
	notEnded, err := client.UnsetServer(ctx, control.UnsetServerRequest{Name: name})
	if err != nil {
		return err
	}
	warnNotEnded(notEnded...)
	warnPATForgotten(s, name)
	fmt.Printf("server %q deleted\n", name)
	return nil
}

// serverDefaultCmd is `pmon server default [name]`: the server a command addresses when it names none.
type serverDefaultCmd struct {
	Name string `arg:"" optional:"" help:"Server to make the default."`
}

func (c *serverDefaultCmd) Run() error {
	ctx := context.Background()
	client, err := control.EnsureDaemon(ctx)
	if err != nil {
		return err
	}
	if c.Name == "" {
		s, err := client.Status(ctx)
		if err != nil {
			return err
		}
		if s.Server(s.DefaultServer) == nil {
			return errors.New("no default server — pick one with `" + self + " server default <name>`")
		}
		fmt.Println(s.DefaultServer)
		return nil
	}
	if err := client.SetDefault(ctx, control.SetDefaultRequest{Name: c.Name}); errors.Is(err, control.ErrUnknownRoute) {
		return errors.New("the running daemon predates `" + self + " server default` — run `" + self + " restart`")
	} else if err != nil {
		return err
	}
	fmt.Printf("server %q is now the default\n", c.Name)
	return nil
}

// serverRenameCmd is `pmon server rename [name] [new-name]`. The AI apps' entries for the server move with it.
type serverRenameCmd struct {
	Name  string `arg:"" optional:"" help:"Server to rename (default: the default server)."`
	To    string `arg:"" optional:"" name:"new-name" help:"New name (default: the name the server advertises)."`
	Force bool   `short:"f" help:"Rename without asking, even with connections open."`
}

func (c *serverRenameCmd) Run() error {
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
	name, err := serverOrDefault(s, c.Name)
	if err != nil {
		return err
	}
	if !c.Force && !confirmDrop(s.ServerLiveConns(name), "Rename anyway?") {
		fmt.Printf("left server %q as it is\n", name)
		return nil
	}
	res, err := client.RenameServer(ctx, control.RenameServerRequest{Name: name, To: c.To})
	if errors.Is(err, control.ErrUnknownRoute) {
		return errors.New("the running daemon predates `" + self + " server rename` — run `" + self + " restart`")
	}
	if err != nil {
		return err
	}
	if res.To == res.Name {
		fmt.Printf("server %q already has that name\n", res.Name)
		return nil
	}
	fmt.Printf("server %q renamed to %q\n", res.Name, res.To)
	if remoteTarget != "" {
		return moveAIEntries(remoteTarget+"/"+res.Name, remoteTarget+"/"+res.To, "")
	}
	def := s.DefaultServer
	if def == res.Name {
		def = res.To
	}
	return moveAIEntries(res.Name, res.To, def)
}

type serverListCmd struct{}

func (serverListCmd) Run() error {
	ctx := context.Background()
	client, err := control.EnsureDaemon(ctx)
	if err != nil {
		return err
	}
	s, err := client.Status(ctx)
	if err != nil {
		return err
	}
	warnVersionSkew(s)
	if err := requireCurrentDaemon(s); err != nil {
		return err
	}
	if len(s.Servers) == 0 {
		fmt.Println("no servers — add one with `" + self + " server set --url <control-plane-url>`")
		return nil
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "SERVER\tURL\tLOGIN")
	for _, srv := range s.Servers {
		name := srv.Name
		if srv.Default {
			name += " (default)"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\n", name, srv.ControlPlane, loginSummary(srv))
	}
	return tw.Flush()
}

// loginSummary is a server's login state in one line.
func loginSummary(srv control.ServerInfo) string {
	switch {
	case !srv.LoggedIn && srv.PAT:
		return "not logged in — MCP through a personal access token"
	case !srv.LoggedIn:
		return "not logged in"
	case srv.ReauthRequired:
		return srv.Principal + " — reauth REQUIRED"
	default:
		return srv.Principal + " — token " + expiryLine(srv.ExpiresAt)
	}
}

// warnPATForgotten tells that a personal access token pmon dropped still works on the server: only the console
// revokes one. s is the status from before the drop.
func warnPATForgotten(s *control.Status, servers ...string) {
	for _, name := range servers {
		if srv := s.Server(name); srv != nil && srv.PAT {
			fmt.Fprintf(os.Stderr, "note: pmon forgot the personal access token for %q, but it stays valid until it expires — revoke it in the console to end it\n", name)
		}
	}
}

func warnNotEnded(servers ...string) {
	for _, name := range servers {
		fmt.Fprintf(os.Stderr, "warning: could not end the %q login on the server; it stays valid there until its TTL ends\n", name)
	}
}

// requireNamingDaemon refuses a URL given without a server name to a daemon that predates naming a server after
// its instance: that daemon reads it as the server called default, and would move that server and log it out.
func requireNamingDaemon(s *control.Status, name string) error {
	if name == "" && s.FixedDefault {
		return errors.New("the running daemon predates naming a server after its instance — name the server, or run `" + self + " restart`")
	}
	return nil
}

// serverOrDefault is name, or the default server when name is empty, as long as it is configured.
func serverOrDefault(s *control.Status, name string) (string, error) {
	switch {
	case name == "" && s.Server(s.DefaultServer) == nil:
		return "", errors.New("no default server — name one, or pick one with `" + self + " server default <name>`")
	case name == "":
		return s.DefaultServer, nil
	case s.Server(name) == nil:
		return "", fmt.Errorf("unknown server %q", name)
	}
	return name, nil
}

// loginHint is the command that logs in to server; the default server needs no name.
func loginHint(server string, isDefault bool) string {
	if isDefault {
		return self + " login"
	}
	return self + " login " + server
}
