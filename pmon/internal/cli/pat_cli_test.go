package cli

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// patFakeCP's `/mcp` takes pmp_good as /mcp takes a live PAT, and refuses any other bearer.
func patFakeCP(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/mcp":
			if r.Header.Get("Authorization") != "Bearer pmp_good" {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"code":"common.invalid_token"}`))
				return
			}
			var msg struct {
				ID json.RawMessage `json:"id"`
			}
			_ = json.NewDecoder(r.Body).Decode(&msg)
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2025-06-18"}}`, msg.ID)
		case "/api/instance":
			http.NotFound(w, r)
		default:
			t.Errorf("unexpected control-plane path %q", r.URL.Path)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

// runWithStdin is run with input piped to pmon's stdin.
func (e *env) runWithStdin(input string, args ...string) (string, error) {
	cmd := exec.Command(e.bin, args...)
	cmd.Env = e.environ()
	cmd.Stdin = strings.NewReader(input)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func TestLoginTokenStoresAPATThatMCPUses(t *testing.T) {
	e := newEnv(t)
	cp := patFakeCP(t)

	for _, args := range [][]string{
		{"login", "pmp_good"}, {"login", "--token=pmp_good"}, {"login", "--token", "pmp_good"},
		{"login", "hr", "--token", "pmp_good"}, {"login", "hr", "--token=pmp_good"}, {"--remote=pmp_good", "status"},
	} {
		out, err := e.run(args...)
		if err == nil || strings.Contains(out, "pmp_good") || !strings.Contains(out, "does not go on the command line") ||
			!strings.Contains(out, "revoke this one in the console") || !strings.Contains(out, "pmon login --token") {
			t.Errorf("pmon %s = %v\n%s\nwant it refused without repeating the token", strings.Join(args, " "), err, out)
		}
	}
	if out, err := e.runWithStdin("pma_notapat\n", "login", "--token", "hr", "--url", cp.URL); err == nil || strings.Contains(out, "pma_notapat") || !strings.Contains(out, "not a personal access token") {
		t.Errorf("login --token of a non-PAT = %v\n%s\nwant it refused without repeating it", err, out)
	}
	if out, err := e.runWithStdin("pmp_"+strings.Repeat("x", patInputLimit), "login", "--token", "hr", "--url", cp.URL); err == nil || strings.Contains(out, "pmp_x") || !strings.Contains(out, "over 4096 bytes") {
		t.Errorf("login --token of oversized input = %v\n%s\nwant it refused, not truncated, without repeating it", err, out)
	}
	if out, err := e.runWithStdin("pmp_good\n", "login", "--token", "--ttl", "60", "hr"); err == nil || !strings.Contains(out, "--ttl") {
		t.Errorf("login --token --ttl = %v\n%s\nwant it refused", err, out)
	}

	out, err := e.runWithStdin("pmp_good\n", "login", "--token", "hr", "--url", cp.URL)
	if err != nil || !strings.Contains(out, `stored a personal access token for "hr"`) {
		t.Fatalf("login --token = %v\n%s", err, out)
	}
	status := e.mustRun(t, "status")
	if !strings.Contains(status, "pat:       set") || !strings.Contains(status, "not logged in") || strings.Contains(status, "pmp_good") {
		t.Errorf("status = %q, want the PAT shown as set, no login, and never the token", status)
	}

	stdout, errOut, err := e.runMCP(t, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`+"\n", "hr")
	if err != nil || !strings.Contains(stdout, `"protocolVersion":"2025-06-18"`) {
		t.Fatalf("pmon mcp over the PAT: %v\nstdout: %s\nstderr: %s", err, stdout, errOut)
	}

	if out, err := e.runWithStdin("pmp_revoked\n", "login", "--token", "hr"); err != nil {
		t.Fatalf("login --token again: %v\n%s", err, out)
	}
	stdout, errOut, err = e.runMCP(t, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`+"\n", "hr")
	if err != nil || !strings.Contains(stdout, "was refused") || !strings.Contains(stdout, "pmon login --token hr") {
		t.Errorf("pmon mcp over a refused PAT: %v\nstdout: %s\nstderr: %s\nwant a JSON-RPC error saying how to replace it", err, stdout, errOut)
	}

	e.mustRun(t, "stop", "--force")
	out = e.mustRun(t, "logout", "hr")
	if !strings.Contains(out, "forgot the personal access token") || !strings.Contains(out, `logged out of "hr"`) {
		t.Errorf("logout with the daemon stopped = %q, want the PAT forgotten and a note that it stays valid on the server", out)
	}
	if status := e.mustRun(t, "status"); strings.Contains(status, "pat:") {
		t.Errorf("status after logout = %q, want the PAT gone", status)
	}
	if onDisk, err := os.ReadFile(filepath.Join(e.stateDir, "config.json")); err != nil || strings.Contains(string(onDisk), "pmp_") {
		t.Errorf("config after logout = %v\n%s\nwant no PAT", err, onDisk)
	}
}
