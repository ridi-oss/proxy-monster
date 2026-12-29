package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/ridi-oss/proxy-monster/pmon/internal/state"
)

// Backend is what the daemon implements for the control API to drive. It exists so the socket server holds no
// daemon state of its own and the daemon holds no HTTP concerns.
type Backend interface {
	// Status is the daemon's current observable state.
	Status() Status
	// Login runs a device-auth flow, reporting each step through onEvent. It returns when the flow finishes.
	Login(ctx context.Context, req LoginRequest, onEvent func(LoginEvent)) error
	// Logout clears credentials and closes brokers, leaving the daemon running.
	Logout(req LogoutRequest) ([]string, error)
	// SetServer creates a server or changes its URL.
	SetServer(req SetServerRequest) (SetServerResult, error)
	// UnsetServer logs a server out and deletes it.
	UnsetServer(req UnsetServerRequest) ([]string, error)
	// SetDefault makes a server the one a command addresses when it names none.
	SetDefault(req SetDefaultRequest) error
	// RenameServer renames a server, keeping its login and sticky ports.
	RenameServer(ctx context.Context, req RenameServerRequest) (RenameServerResult, error)
	// AddRemote saves an SSH target and keeps a connection to its daemon.
	AddRemote(req RemoteRequest) error
	// RemoveRemote closes a remote's connection and forgets it.
	RemoveRemote(req RemoteRequest) error
	// ReconnectRemote makes a remote that is not connected try again now.
	ReconnectRemote(req RemoteRequest) error
	// StartRemote starts the pmon daemon on a connected remote and returns once it answers.
	StartRemote(ctx context.Context, req RemoteRequest) error
	// Reload forces an immediate rediscovery.
	Reload()
	// Subscribe opens a state-change stream; the returned cancel must be called when the stream ends.
	Subscribe() (<-chan Event, func())
	// Shutdown asks the daemon to exit gracefully.
	Shutdown()
	// MCPToken mints an MCP access token from a server's login, else hands out its personal access token.
	MCPToken(ctx context.Context, req MCPTokenRequest) (MCPToken, error)
	// SetPAT stores a personal access token on a server.
	SetPAT(ctx context.Context, req SetPATRequest) (SetPATResult, error)
}

// Server serves the control API on the daemon's unix socket.
type Server struct {
	backend Backend
	ln      net.Listener
	sockets []string
	srv     *http.Server
}

// Listen binds the control socket, recovering from stale paths after the caller takes the daemon lock.
func Listen(backend Backend) (*Server, error) {
	if _, err := state.EnsureDir(); err != nil {
		return nil, err
	}
	sockets, err := state.SocketPaths()
	if err != nil {
		return nil, err
	}
	canonical := sockets[0]
	if err := os.Remove(canonical); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("could not clear the stale control socket %s: %w", canonical, err)
	}
	ln, err := net.Listen("unix", canonical)
	if err != nil {
		return nil, fmt.Errorf("listen %s: %w", canonical, err)
	}
	if err := os.Chmod(canonical, 0o600); err != nil {
		ln.Close()
		os.Remove(canonical)
		return nil, fmt.Errorf("chmod %s: %w", canonical, err)
	}
	activeSockets := []string{canonical}
	for _, alias := range sockets[1:] {
		if err := os.Remove(alias); err != nil && !errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err := os.Symlink(canonical, alias); err != nil {
			continue
		}
		activeSockets = append(activeSockets, alias)
	}

	s := &Server{backend: backend, ln: ln, sockets: activeSockets}
	mux := http.NewServeMux()
	mux.HandleFunc(PathStatus, s.handleStatus)
	mux.HandleFunc(PathLogin, s.handleLogin)
	mux.HandleFunc(PathLogout, s.handleLogout)
	mux.HandleFunc(PathServerSet, s.handleServerSet)
	mux.HandleFunc(PathServerUnset, s.handleServerUnset)
	mux.HandleFunc(PathServerDefault, s.handleServerDefault)
	mux.HandleFunc(PathServerRename, s.handleServerRename)
	mux.HandleFunc(PathServerPAT, s.handleServerPAT)
	mux.HandleFunc(PathRemoteAdd, s.remoteHandler(s.backend.AddRemote))
	mux.HandleFunc(PathRemoteRemove, s.remoteHandler(s.backend.RemoveRemote))
	mux.HandleFunc(PathRemoteReconnect, s.remoteHandler(s.backend.ReconnectRemote))
	mux.HandleFunc(PathRemoteStart, func(w http.ResponseWriter, r *http.Request) {
		s.remoteHandler(func(req RemoteRequest) error { return s.backend.StartRemote(r.Context(), req) })(w, r)
	})
	mux.HandleFunc(PathReload, s.handleReload)
	mux.HandleFunc(PathShutdown, s.handleShutdown)
	mux.HandleFunc(PathEvents, s.handleEvents)
	mux.HandleFunc(PathMCPToken, s.handleMCPToken)
	s.srv = &http.Server{Handler: mux}
	return s, nil
}

// Serve runs the control API until ctx ends, then closes the socket.
func (s *Server) Serve(ctx context.Context) error {
	go func() {
		<-ctx.Done()
		// Close rather than Shutdown: /login and /events are long-lived streams whose handlers exit on their
		// own ctx, and a graceful Shutdown would block on them.
		s.srv.Close()
	}()
	err := s.srv.Serve(s.ln)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// Close stops serving and removes the socket paths.
func (s *Server) Close() {
	s.srv.Close()
	removeSockets(s.sockets)
}

func removeSockets(sockets []string) {
	for _, socket := range sockets {
		os.Remove(socket)
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, err error) {
	writeJSON(w, code, ErrorResponse{Error: err.Error()})
}

// requireMethod rejects a mismatched method, so a GET can't trigger a login.
func requireMethod(w http.ResponseWriter, r *http.Request, method string) bool {
	if r.Method != method {
		writeErr(w, http.StatusMethodNotAllowed, fmt.Errorf("%s requires %s", r.URL.Path, method))
		return false
	}
	return true
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodGet) {
		return
	}
	writeJSON(w, http.StatusOK, s.backend.Status())
}

// handleLogin streams the flow's steps as newline-delimited JSON, so the peer shows the verification prompt
// the moment it exists rather than after the whole flow completes.
func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) {
		return
	}
	var req LoginRequest
	if r.Body != nil {
		_ = json.NewDecoder(r.Body).Decode(&req) // an empty body is valid: reuse the saved control plane
	}
	w.Header().Set("Content-Type", "application/x-ndjson")
	w.WriteHeader(http.StatusOK)
	flusher, _ := w.(http.Flusher)

	var mu sync.Mutex
	emit := func(ev LoginEvent) {
		mu.Lock()
		defer mu.Unlock()
		_ = json.NewEncoder(w).Encode(ev)
		if flusher != nil {
			flusher.Flush()
		}
	}
	if err := s.backend.Login(r.Context(), req, emit); err != nil {
		emit(LoginEvent{Kind: "error", Error: err.Error()})
	}
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) {
		return
	}
	var req LogoutRequest
	if r.Body != nil {
		_ = json.NewDecoder(r.Body).Decode(&req) // an empty body logs out the default server
	}
	notEnded, err := s.backend.Logout(req)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, LogoutResult{Status: s.backend.Status(), NotEndedOnServer: notEnded})
}

func (s *Server) handleServerSet(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) {
		return
	}
	var req SetServerRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	res, err := s.backend.SetServer(req)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleServerUnset(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) {
		return
	}
	var req UnsetServerRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	notEnded, err := s.backend.UnsetServer(req)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, LogoutResult{Status: s.backend.Status(), NotEndedOnServer: notEnded})
}

func (s *Server) handleServerDefault(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) {
		return
	}
	var req SetDefaultRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if err := s.backend.SetDefault(req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, s.backend.Status())
}

func (s *Server) remoteHandler(apply func(RemoteRequest) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !requireMethod(w, r, http.MethodPost) {
			return
		}
		var req RemoteRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		if err := apply(req); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusOK, s.backend.Status())
	}
}

func (s *Server) handleServerRename(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) {
		return
	}
	var req RenameServerRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	res, err := s.backend.RenameServer(r.Context(), req)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleServerPAT(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) {
		return
	}
	var req SetPATRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	res, err := s.backend.SetPAT(r.Context(), req)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleReload(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) {
		return
	}
	s.backend.Reload()
	writeJSON(w, http.StatusOK, s.backend.Status())
}

func (s *Server) handleShutdown(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "stopping"})
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
	s.backend.Shutdown()
}

func (s *Server) handleMCPToken(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) {
		return
	}
	var req MCPTokenRequest
	if r.Body != nil {
		_ = json.NewDecoder(r.Body).Decode(&req) // an empty body names the default server
	}
	tok, err := s.backend.MCPToken(r.Context(), req)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, tok)
}

// eventKeepalive bounds how long /events can sit silent, so a peer notices a dead socket promptly.
const eventKeepalive = 30 * time.Second

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodGet) {
		return
	}
	events, cancel := s.backend.Subscribe()
	defer cancel()

	w.Header().Set("Content-Type", "application/x-ndjson")
	w.WriteHeader(http.StatusOK)
	flusher, _ := w.(http.Flusher)
	enc := json.NewEncoder(w)

	// Send the current state immediately, so a peer formats correctly without a separate /status call.
	current := s.backend.Status()
	if err := enc.Encode(Event{Kind: "status", Status: &current}); err != nil {
		return
	}
	if flusher != nil {
		flusher.Flush()
	}

	t := time.NewTicker(eventKeepalive)
	defer t.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case ev, ok := <-events:
			if !ok {
				return
			}
			if err := enc.Encode(ev); err != nil {
				return
			}
		case <-t.C:
			// A bare newline: harmless to the peer's line decoder, and it surfaces a broken pipe.
			if _, err := w.Write([]byte("\n")); err != nil {
				return
			}
		}
		if flusher != nil {
			flusher.Flush()
		}
	}
}
