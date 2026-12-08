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
	"mime"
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
	AuthToken    string
	DisableUI    bool
	AllowedHosts []string
	OnListen     func(addr string)
}

type httpSessionEntry struct {
	lastSeen time.Time
	profile  string
}

type httpSessionStore struct {
	mu       sync.Mutex
	sessions map[string]httpSessionEntry
}

func newHTTPSessionStore() *httpSessionStore {
	return &httpSessionStore{
		sessions: make(map[string]httpSessionEntry),
	}
}

func (s *httpSessionStore) create(profile string) string {
	var buf [16]byte
	_, _ = rand.Read(buf[:])
	id := hex.EncodeToString(buf[:])
	now := time.Now()
	s.mu.Lock()
	s.sessions[id] = httpSessionEntry{lastSeen: now, profile: profile}
	if len(s.sessions) > 1024 {
		cutoff := now.Add(-sessionTTL)
		for k, ent := range s.sessions {
			if ent.lastSeen.Before(cutoff) {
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
		for k, ent := range s.sessions {
			all = append(all, entry{id: k, ts: ent.lastSeen})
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

func (s *httpSessionStore) touch(id, profile string) bool {
	if id == "" {
		return true
	}
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	ent, ok := s.sessions[id]
	if !ok {
		return false
	}
	if ent.profile != profile {
		return false
	}
	if now.Sub(ent.lastSeen) > sessionTTL {
		delete(s.sessions, id)
		return false
	}
	ent.lastSeen = now
	s.sessions[id] = ent
	return true
}

func (s *httpSessionStore) delete(id, profile string) {
	if id == "" {
		return
	}
	s.mu.Lock()
	if ent, ok := s.sessions[id]; ok && ent.profile == profile {
		delete(s.sessions, id)
	}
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

func setReadDeadline(w http.ResponseWriter, d time.Duration) {
	rc := http.NewResponseController(w)
	if d <= 0 {
		_ = rc.SetReadDeadline(time.Time{})
		return
	}
	_ = rc.SetReadDeadline(time.Now().Add(d))
}

// readBoundedBody enforces a bounded read deadline strictly while reading the request body,
// then clears the read deadline so long-lived HITL approvals and slow tools are never aborted by Go's background read.
func readBoundedBody(w http.ResponseWriter, r *http.Request, maxBytes int64, timeout time.Duration) ([]byte, bool, error) {
	setReadDeadline(w, timeout)
	defer setReadDeadline(w, 0)
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBytes+1))
	if err != nil {
		return nil, false, err
	}
	if int64(len(body)) > maxBytes {
		return nil, true, nil
	}
	return body, false, nil
}

// decodeBoundedJSON reads a POST JSON body under a bounded read deadline (cleared immediately afterward)
// and decodes it into dst. When allowEmpty is true, an empty body succeeds without error.
func decodeBoundedJSON(w http.ResponseWriter, r *http.Request, maxBytes int64, dst any, allowEmpty bool) (tooLarge bool, err error) {
	body, over, rErr := readBoundedBody(w, r, maxBytes, 30*time.Second)
	if rErr != nil {
		return false, rErr
	}
	if over {
		return true, nil
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		if allowEmpty {
			return false, nil
		}
		return false, io.EOF
	}
	return false, json.Unmarshal(trimmed, dst)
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
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) { g.serveMetrics(w, r, opts) })
	mux.HandleFunc("/favicon.ico", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })

	mcpHandler := func(w http.ResponseWriter, r *http.Request) {
		if !allowedHostHeader(r.Host, opts.AllowedHosts) {
			writeJSONRPCError(w, http.StatusForbidden, jsonrpc.CodeInvalidRequest, "forbidden Host header")
			return
		}
		if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" && !allowedOriginWithHosts(origin, r.Host, opts.AllowedHosts) {
			writeJSONRPCError(w, http.StatusForbidden, jsonrpc.CodeInvalidRequest, "forbidden Origin header")
			return
		}

		if opts.AuthToken != "" && !authorizedBearer(r.Header.Get("Authorization"), opts.AuthToken) {
			w.Header().Set("WWW-Authenticate", `Bearer realm="mcplazy"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}

		reqProfile := ProfileFromContext(r.Context())
		if reqProfile != "" && !g.HasProfile(reqProfile) {
			writeJSONRPCError(w, http.StatusNotFound, jsonrpc.CodeInvalidRequest, "unknown profile: "+reqProfile)
			return
		}

		pvVals := r.Header.Values("MCP-Protocol-Version")
		if len(pvVals) > 1 {
			writeJSONRPCError(w, http.StatusBadRequest, jsonrpc.CodeHeaderMismatch, "duplicate MCP-Protocol-Version headers are not allowed")
			return
		}
		if len(pvVals) == 1 {
			if pv := strings.TrimSpace(pvVals[0]); pv != "" && !isSupportedProtocolVersion(pv) {
				writeJSONRPCErrorWithData(w, http.StatusBadRequest, jsonrpc.CodeUnsupportedProtocolVersion, "unsupported MCP-Protocol-Version header: "+pv, map[string]any{
					"requested": pv,
					"supported": SupportedProtocolVersions,
				})
				return
			}
		}

		switch r.Method {
		case http.MethodDelete:
			sessions.delete(r.Header.Get("Mcp-Session-Id"), reqProfile)
			w.WriteHeader(http.StatusNoContent)
			return

		case http.MethodPost:
			// handled below

		default:
			w.Header().Set("Allow", "POST, DELETE")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		body, tooLarge, err := readBoundedBody(w, r, jsonrpc.DefaultMaxMsgSize, 30*time.Second)
		if err != nil {
			writeJSONRPCError(w, http.StatusBadRequest, jsonrpc.CodeParseError, "read body failed: "+err.Error())
			return
		}
		if tooLarge {
			writeJSONRPCError(w, http.StatusRequestEntityTooLarge, jsonrpc.CodeParseError, jsonrpc.ErrFrameTooLarge.Error())
			return
		}
		trimmed := bytes.TrimSpace(body)
		if len(trimmed) == 0 {
			writeJSONRPCError(w, http.StatusBadRequest, jsonrpc.CodeParseError, "empty request body")
			return
		}

		reqSID := r.Header.Get("Mcp-Session-Id")
		if reqSID != "" && !sessions.touch(reqSID, reqProfile) {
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
				if hdrErr := validateMCPMirrorHeaders(r, &msg); hdrErr != "" {
					writeJSONRPCError(w, http.StatusBadRequest, jsonrpc.CodeHeaderMismatch, hdrErr)
					return
				}
				if msg.IsNotification() || msg.IsResponse() {
					continue
				}
				if msg.Method == "initialize" && reqSID == "" && newSID == "" {
					newSID = sessions.create(reqProfile)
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
		if hdrErr := validateMCPMirrorHeaders(r, &msg); hdrErr != "" {
			writeJSONRPCError(w, http.StatusBadRequest, jsonrpc.CodeHeaderMismatch, hdrErr)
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
			reqSID = sessions.create(reqProfile)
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
	mux.HandleFunc("/mcp/", func(w http.ResponseWriter, r *http.Request) {
		profileName := strings.TrimPrefix(r.URL.Path, "/mcp/")
		if profileName == "" || strings.Contains(profileName, "/") {
			http.NotFound(w, r)
			return
		}
		mcpHandler(w, r.WithContext(WithProfile(r.Context(), profileName)))
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		if !opts.DisableUI && r.Method == http.MethodGet && strings.Contains(strings.ToLower(r.Header.Get("Accept")), "text/html") {
			if !allowedHostHeader(r.Host, opts.AllowedHosts) {
				http.Error(w, "forbidden Host header", http.StatusForbidden)
				return
			}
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
	writeJSONRPCErrorWithData(w, statusCode, rpcCode, msg, nil)
}

func writeJSONRPCErrorWithData(w http.ResponseWriter, statusCode, rpcCode int, msg string, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(statusCode)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(jsonrpc.NewErrorResponseWithData(nil, rpcCode, msg, data))
}

func decodeRFC2047Header(val string) string {
	if !strings.Contains(val, "=?") {
		return val
	}
	dec := new(mime.WordDecoder)
	if out, err := dec.DecodeHeader(val); err == nil {
		return out
	}
	return val
}

func validateMCPMirrorHeaders(r *http.Request, msg *jsonrpc.Message) string {
	// Per MCP 2026-07-28, if both HTTP MCP-Protocol-Version and params._meta protocolVersion are sent, they must match.
	if pv := strings.TrimSpace(r.Header.Get("MCP-Protocol-Version")); pv != "" && len(bytes.TrimSpace(msg.Params)) > 0 {
		var metaWrap struct {
			Meta map[string]any `json:"_meta"`
		}
		if json.Unmarshal(msg.Params, &metaWrap) == nil && metaWrap.Meta != nil {
			if mpv, ok := metaWrap.Meta["io.modelcontextprotocol/protocolVersion"].(string); ok && strings.TrimSpace(mpv) != "" && strings.TrimSpace(mpv) != pv {
				return "MCP-Protocol-Version header does not match params._meta protocolVersion"
			}
		}
	}

	methodVals := r.Header.Values("Mcp-Method")
	if len(methodVals) > 1 {
		return "duplicate Mcp-Method headers are not allowed"
	}
	if len(methodVals) == 1 {
		hm := strings.TrimSpace(methodVals[0])
		if hm != "" && hm != msg.Method {
			return "Mcp-Method header does not match JSON-RPC method"
		}
	}

	nameVals := r.Header.Values("Mcp-Name")
	if len(nameVals) > 1 {
		return "duplicate Mcp-Name headers are not allowed"
	}
	if len(nameVals) == 1 {
		hn := strings.TrimSpace(decodeRFC2047Header(nameVals[0]))
		if hn != "" {
			switch msg.Method {
			case "tools/call", "prompts/get":
				var p struct {
					Name string `json:"name"`
				}
				if err := json.Unmarshal(msg.Params, &p); err != nil || strings.TrimSpace(p.Name) == "" || hn != p.Name {
					return "Mcp-Name header does not match JSON-RPC params.name"
				}
			case "resources/read":
				var p struct {
					URI string `json:"uri"`
				}
				if err := json.Unmarshal(msg.Params, &p); err != nil || strings.TrimSpace(p.URI) == "" || hn != p.URI {
					return "Mcp-Name header does not match JSON-RPC params.uri"
				}
			default:
				return "Mcp-Name header is only valid for tools/call, resources/read, and prompts/get"
			}
		}
	}
	return ""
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

func matchesExtraAllowedHost(host, port string, extraAllowed []string) bool {
	for _, entry := range extraAllowed {
		e := strings.TrimSpace(entry)
		if e == "" {
			continue
		}
		if eHost, ePort, err := net.SplitHostPort(e); err == nil {
			eh := strings.Trim(eHost, "[]")
			if ip := net.ParseIP(eh); ip != nil {
				eh = ip.String()
			}
			if strings.EqualFold(eh, host) && ePort == port {
				return true
			}
			continue
		}
		eh := strings.Trim(e, "[]")
		if ip := net.ParseIP(eh); ip != nil {
			eh = ip.String()
		}
		if strings.EqualFold(eh, host) {
			return true
		}
	}
	return false
}

// allowedHostHeader defends against DNS rebinding attacks (CVE-2026-42559 / CVE-2026-77359)
// even on same-origin GET requests where browsers omit the Origin header.
// Permits loopback hosts, IP literals (immune to DNS rebinding), and explicitly configured extraAllowed hosts.
func allowedHostHeader(reqHost string, extraAllowed []string) bool {
	trimmed := strings.TrimSpace(reqHost)
	if trimmed == "" {
		return false
	}
	_, _, hasExplicitPortErr := net.SplitHostPort(trimmed)
	hasExplicitPort := hasExplicitPortErr == nil
	host, port := normalizeHostPort("http", trimmed)
	if host == "" {
		return false
	}
	if isLoopbackHost(host) || net.ParseIP(host) != nil {
		return true
	}
	if matchesExtraAllowedHost(host, port, extraAllowed) {
		return true
	}
	// Behind an HTTPS reverse proxy on default port 443, the forwarded Host header omits ":443".
	if !hasExplicitPort && matchesExtraAllowedHost(host, "443", extraAllowed) {
		return true
	}
	return false
}

// allowedOrigin permits loopback origins (e.g. local MCP Inspector / dev clients on another port)
// and same-origin IP-literal hosts, blocking cross-site requests and hostname-based DNS rebinding.
func allowedOrigin(rawOrigin, reqHost string) bool {
	return allowedOriginWithHosts(rawOrigin, reqHost, nil)
}

func allowedOriginWithHosts(rawOrigin, reqHost string, extraAllowed []string) bool {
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
	oHost, oPort := normalizeHostPort(u.Scheme, u.Host)
	if reqHost != "" && (net.ParseIP(host) != nil || matchesExtraAllowedHost(oHost, oPort, extraAllowed)) {
		rHost, rPort := normalizeHostPort(u.Scheme, reqHost)
		if oHost == rHost && oPort == rPort {
			return true
		}
	}
	return false
}

// allowedConsoleOrigin enforces strict same-origin (matching normalized host AND port) for /api/*,
// blocking cross-port local web pages while allowing same-origin loopback, LAN IP, or explicitly allowed hosts.
func allowedConsoleOrigin(rawOrigin, reqHost string) bool {
	return allowedConsoleOriginWithHosts(rawOrigin, reqHost, nil)
}

func allowedConsoleOriginWithHosts(rawOrigin, reqHost string, extraAllowed []string) bool {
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
	if strings.TrimSpace(reqHost) == "" {
		return false
	}
	oHost, oPort := normalizeHostPort(u.Scheme, u.Host)
	if !isLoopbackHost(oHost) && net.ParseIP(oHost) == nil && !matchesExtraAllowedHost(oHost, oPort, extraAllowed) {
		return false
	}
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
	for _, sv := range SupportedProtocolVersions {
		if v == sv {
			return true
		}
	}
	return false
}
