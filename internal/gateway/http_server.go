package gateway

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/r3379722985-arch/mcplazy/internal/jsonrpc"
)

const (
	maxHTTPSessions = 4096
	maxBatchSize    = 100
	sessionTTL      = 24 * time.Hour
)

// HTTPOptions configures the shared Streamable HTTP daemon and embedded Web Console.
type HTTPOptions struct {
	AuthToken string
	DisableUI bool
	OnListen  func(addr string)
}

type httpSessionStore struct {
	mu       sync.Mutex
	sessions map[string]time.Time
}

func newHTTPSessionStore() *httpSessionStore {
	return &httpSessionStore{
		sessions: make(map[string]time.Time),
	}
}

func (s *httpSessionStore) create() string {
	var buf [16]byte
	_, _ = rand.Read(buf[:])
	id := hex.EncodeToString(buf[:])
	now := time.Now()
	s.mu.Lock()
	s.sessions[id] = now
	if len(s.sessions) > 1024 {
		cutoff := now.Add(-sessionTTL)
		for k, ts := range s.sessions {
			if ts.Before(cutoff) {
				delete(s.sessions, k)
			}
		}
	}
	// Hard upper bound so misbehaving clients cannot leak memory within 24h.
	if len(s.sessions) > maxHTTPSessions {
		type entry struct {
			id string
			ts time.Time
		}
		all := make([]entry, 0, len(s.sessions))
		for k, ts := range s.sessions {
			all = append(all, entry{id: k, ts: ts})
		}
		sort.Slice(all, func(i, j int) bool { return all[i].ts.Before(all[j].ts) })
		excess := len(all) - maxHTTPSessions
		for i := 0; i < excess; i++ {
			delete(s.sessions, all[i].id)
		}
	}
	s.mu.Unlock()
	return id
}

func (s *httpSessionStore) touch(id string) bool {
	if id == "" {
		return true
	}
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	ts, ok := s.sessions[id]
	if !ok {
		return false
	}
	if now.Sub(ts) > sessionTTL {
		delete(s.sessions, id)
		return false
	}
	s.sessions[id] = now
	return true
}

func (s *httpSessionStore) delete(id string) {
	if id == "" {
		return
	}
	s.mu.Lock()
	delete(s.sessions, id)
	s.mu.Unlock()
}

func setWriteDeadline(w http.ResponseWriter, d time.Duration) {
	rc := http.NewResponseController(w)
	if d <= 0 {
		_ = rc.SetWriteDeadline(time.Time{})
		return
	}
	_ = rc.SetWriteDeadline(time.Now().Add(d))
}

func serveHealthz(w http.ResponseWriter, r *http.Request) {
	setWriteDeadline(w, 15*time.Second)
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	writeJSONNoEscape(w, map[string]any{
		"status":  "ok",
		"name":    ServerName,
		"version": ServerVersion,
	})
}

// HTTPHandler returns an http.Handler implementing MCP Streamable HTTP (/mcp, /), /ui, and /healthz.
func (g *Gateway) HTTPHandler(opts HTTPOptions) http.Handler {
	sessions := newHTTPSessionStore()
	mux := http.NewServeMux()

	mux.HandleFunc("/healthz", serveHealthz)
	mux.HandleFunc("/favicon.ico", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })

	mcpHandler := func(w http.ResponseWriter, r *http.Request) {
		if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" && !allowedOrigin(origin, r.Host) {
			writeJSONRPCError(w, http.StatusForbidden, jsonrpc.CodeInvalidRequest, "forbidden Origin header")
			return
		}

		if opts.AuthToken != "" && !authorizedBearer(r.Header.Get("Authorization"), opts.AuthToken) {
			w.Header().Set("WWW-Authenticate", `Bearer realm="mcplazy"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}

		if pv := strings.TrimSpace(r.Header.Get("MCP-Protocol-Version")); pv != "" && !isSupportedProtocolVersion(pv) {
			writeJSONRPCError(w, http.StatusBadRequest, jsonrpc.CodeInvalidRequest, "unsupported MCP-Protocol-Version header: "+pv)
			return
		}

		switch r.Method {
		case http.MethodDelete:
			sessions.delete(r.Header.Get("Mcp-Session-Id"))
			w.WriteHeader(http.StatusNoContent)
			return

		case http.MethodPost:
			// handled below

		default:
			w.Header().Set("Allow", "POST, DELETE")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		body, err := io.ReadAll(io.LimitReader(r.Body, jsonrpc.DefaultMaxMsgSize+1))
		if err != nil {
			writeJSONRPCError(w, http.StatusBadRequest, jsonrpc.CodeParseError, "read body failed: "+err.Error())
			return
		}
		if len(body) > jsonrpc.DefaultMaxMsgSize {
			writeJSONRPCError(w, http.StatusRequestEntityTooLarge, jsonrpc.CodeParseError, jsonrpc.ErrFrameTooLarge.Error())
			return
		}
		trimmed := bytes.TrimSpace(body)
		if len(trimmed) == 0 {
			writeJSONRPCError(w, http.StatusBadRequest, jsonrpc.CodeParseError, "empty request body")
			return
		}

		reqSID := r.Header.Get("Mcp-Session-Id")
		if reqSID != "" && !sessions.touch(reqSID) {
			writeJSONRPCError(w, http.StatusNotFound, jsonrpc.CodeInvalidRequest, "unknown or expired Mcp-Session-Id")
			return
		}

		// Support both single JSON-RPC object and JSON-RPC batch array.
		if trimmed[0] == '[' {
			var batch []json.RawMessage
			if err := json.Unmarshal(trimmed, &batch); err != nil || len(batch) == 0 {
				writeJSONRPCError(w, http.StatusBadRequest, jsonrpc.CodeInvalidRequest, "invalid JSON-RPC batch")
				return
			}
			if len(batch) > maxBatchSize {
				writeJSONRPCError(w, http.StatusBadRequest, jsonrpc.CodeInvalidRequest, "JSON-RPC batch exceeds maximum size")
				return
			}
			responses := make([]*jsonrpc.Message, 0, len(batch))
			var newSID string
			for _, rawItem := range batch {
				itemTrim := bytes.TrimSpace(rawItem)
				if len(itemTrim) == 0 || itemTrim[0] != '{' {
					responses = append(responses, jsonrpc.NewErrorResponse(nil, jsonrpc.CodeInvalidRequest, "JSON-RPC request must be an object"))
					continue
				}
				var msg jsonrpc.Message
				if err := json.Unmarshal(itemTrim, &msg); err != nil {
					responses = append(responses, jsonrpc.NewErrorResponse(nil, jsonrpc.CodeInvalidRequest, err.Error()))
					continue
				}
				if msg.IsNotification() || msg.IsResponse() {
					continue
				}
				if msg.Method == "initialize" && reqSID == "" && newSID == "" {
					newSID = sessions.create()
				}
				if resp := g.HandleMessage(r.Context(), &msg); resp != nil {
					responses = append(responses, resp)
				}
			}
			if newSID != "" {
				w.Header().Set("Mcp-Session-Id", newSID)
			} else if reqSID != "" {
				w.Header().Set("Mcp-Session-Id", reqSID)
			}
			if len(responses) == 0 {
				w.WriteHeader(http.StatusAccepted)
				return
			}
			writeJSONNoEscape(w, responses)
			return
		}

		if trimmed[0] != '{' {
			if json.Valid(trimmed) {
				writeJSONRPCError(w, http.StatusBadRequest, jsonrpc.CodeInvalidRequest, "JSON-RPC request must be an object or batch array")
			} else {
				writeJSONRPCError(w, http.StatusBadRequest, jsonrpc.CodeParseError, "malformed jsonrpc message")
			}
			return
		}
		var msg jsonrpc.Message
		if err := json.Unmarshal(trimmed, &msg); err != nil {
			writeJSONRPCError(w, http.StatusBadRequest, jsonrpc.CodeParseError, "malformed jsonrpc message: "+err.Error())
			return
		}

		if msg.IsNotification() || msg.IsResponse() {
			if reqSID != "" {
				w.Header().Set("Mcp-Session-Id", reqSID)
			}
			w.WriteHeader(http.StatusAccepted)
			return
		}

		if msg.Method == "initialize" && reqSID == "" {
			reqSID = sessions.create()
		}
		resp := g.HandleMessage(r.Context(), &msg)
		if reqSID != "" {
			w.Header().Set("Mcp-Session-Id", reqSID)
		}
		if resp == nil {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		writeJSONNoEscape(w, resp)
	}

	if !opts.DisableUI {
		g.registerUIRoutes(mux, opts, true)
	}
	mux.HandleFunc("/mcp", mcpHandler)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		if !opts.DisableUI && r.Method == http.MethodGet && strings.Contains(strings.ToLower(r.Header.Get("Accept")), "text/html") {
			http.Redirect(w, r, "/ui/", http.StatusFound)
			return
		}
		mcpHandler(w, r)
	})
	return mux
}

func serveListener(ctx context.Context, addr string, handler http.Handler, onListen func(string)) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	if onListen != nil {
		onListen(ln.Addr().String())
	}

	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}

	errCh := make(chan error, 1)
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		return nil
	}
}

// ServeHTTP starts a shared Streamable HTTP daemon on addr and shuts down gracefully on ctx.Done().
func (g *Gateway) ServeHTTP(ctx context.Context, addr string, opts HTTPOptions) error {
	return serveListener(ctx, addr, g.HTTPHandler(opts), opts.OnListen)
}

func authorizedBearer(headerVal, expectedToken string) bool {
	v := strings.TrimSpace(headerVal)
	if len(v) < 7 || !strings.EqualFold(v[:7], "Bearer ") {
		return false
	}
	got := strings.TrimSpace(v[7:])
	return subtle.ConstantTimeCompare([]byte(got), []byte(expectedToken)) == 1
}

func writeJSONNoEscape(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func writeJSONRPCError(w http.ResponseWriter, statusCode, rpcCode int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(statusCode)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(jsonrpc.NewErrorResponse(nil, rpcCode, msg))
}

func isLoopbackHost(host string) bool {
	h := strings.Trim(strings.TrimSpace(host), "[]")
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func normalizeHostPort(scheme, hostPort string) (string, string) {
	hp := strings.TrimSpace(hostPort)
	host, port, err := net.SplitHostPort(hp)
	if err != nil {
		host = strings.Trim(hp, "[]")
		if strings.EqualFold(scheme, "https") {
			port = "443"
		} else {
			port = "80"
		}
	}
	host = strings.Trim(host, "[]")
	if ip := net.ParseIP(host); ip != nil {
		host = ip.String()
	}
	return strings.ToLower(host), port
}

// allowedOrigin permits loopback origins (e.g. local MCP Inspector / dev clients on another port)
// and same-origin IP-literal hosts, blocking cross-site requests and hostname-based DNS rebinding.
func allowedOrigin(rawOrigin, reqHost string) bool {
	trimmed := strings.TrimSpace(rawOrigin)
	if trimmed == "" || strings.EqualFold(trimmed, "null") {
		return false
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" || u.User != nil {
		return false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	host := u.Hostname()
	if isLoopbackHost(host) {
		return true
	}
	if reqHost != "" && net.ParseIP(host) != nil {
		oHost, oPort := normalizeHostPort(u.Scheme, u.Host)
		rHost, rPort := normalizeHostPort(u.Scheme, reqHost)
		if oHost == rHost && oPort == rPort {
			return true
		}
	}
	return false
}

// allowedConsoleOrigin enforces strict same-origin (matching normalized host AND port) for /api/*,
// blocking cross-port local web pages while allowing same-origin loopback or LAN IP console access.
func allowedConsoleOrigin(rawOrigin, reqHost string) bool {
	trimmed := strings.TrimSpace(rawOrigin)
	if trimmed == "" || strings.EqualFold(trimmed, "null") {
		return false
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" || u.User != nil {
		return false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	host := u.Hostname()
	if !isLoopbackHost(host) && net.ParseIP(host) == nil {
		return false
	}
	if strings.TrimSpace(reqHost) == "" {
		return false
	}
	oHost, oPort := normalizeHostPort(u.Scheme, u.Host)
	rHost, rPort := normalizeHostPort(u.Scheme, reqHost)
	return oHost == rHost && oPort == rPort
}

// IsLoopbackAddr reports whether addr targets a local loopback host (127.0.0.1, localhost, ::1).
func IsLoopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	return isLoopbackHost(host)
}

func isSupportedProtocolVersion(v string) bool {
	switch v {
	case "2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25":
		return true
	default:
		return false
	}
}
