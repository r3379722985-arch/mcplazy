package pool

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
	"net/url"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/r3379722985-arch/mcplazy/internal/config"
	"github.com/r3379722985-arch/mcplazy/internal/jsonrpc"
)

const (
	httpClientVersion      = "1.2.0"
	mcpHTTPProtocolVersion = "2025-11-25"
)

var errSessionExpired = errors.New("remote MCP session expired")

// HTTPClient connects to a remote MCP server over Streamable HTTP (JSON or SSE responses).
type HTTPClient struct {
	name       string
	url        string
	headers    map[string]string
	httpClient *http.Client
	stderrSink io.Writer

	nextID          atomic.Int64
	dead            atomic.Bool
	closedByGateway atomic.Bool
	closeOnce       sync.Once
	baseCtx         context.Context
	baseCancel      context.CancelFunc
	done            chan struct{}

	sessMu          sync.RWMutex
	sessionID       string
	protocolVersion string
	caps            ServerCapabilities
}

// StartHTTPClient creates a remote MCP HTTP client and completes the MCP initialize handshake.
func StartHTTPClient(ctx context.Context, name string, cfg config.ServerConfig, stderrSink io.Writer) (*HTTPClient, error) {
	dialer := &net.Dialer{
		Timeout:   30 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	tr := &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		DialContext:         dialer.DialContext,
		MaxIdleConns:        32,
		MaxIdleConnsPerHost: 16,
		IdleConnTimeout:     90 * time.Second,
	}
	if cfg.BlockPrivateNetEnabled() {
		// Bypass ambient HTTP_PROXY and validate every resolved IP at connect time to prevent SSRF / DNS rebinding.
		tr.Proxy = nil
		tr.DialContext = safeDialContext(dialer)
	}
	hdrs := make(map[string]string, len(cfg.Headers))
	for k, v := range cfg.Headers {
		hdrs[k] = v
	}

	baseCtx, baseCancel := context.WithCancel(context.Background())
	c := &HTTPClient{
		baseCtx:    baseCtx,
		baseCancel: baseCancel,
		name:       name,
		url:        cfg.URL,
		headers:    hdrs,
		httpClient: &http.Client{
			Transport:     tr,
			CheckRedirect: strictRemoteRedirect,
		},
		stderrSink: stderrSink,
		done:       make(chan struct{}),
	}

	initCtx, cancel := context.WithTimeout(ctx, cfg.StartupTimeout.Duration)
	defer cancel()

	initParams := map[string]any{
		"protocolVersion": mcpHTTPProtocolVersion,
		"capabilities":    map[string]any{},
		"clientInfo": map[string]any{
			"name":    "mcplazy",
			"version": httpClientVersion,
		},
	}
	initRes, err := c.Call(initCtx, "initialize", initParams)
	if err != nil {
		c.Close()
		return nil, fmt.Errorf("initialize remote server %q: %w", name, err)
	}
	var initOut struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	if err := json.Unmarshal(initRes, &initOut); err == nil && strings.TrimSpace(initOut.ProtocolVersion) != "" {
		c.setProtocolVersion(strings.TrimSpace(initOut.ProtocolVersion))
	}
	c.caps = parseServerCapabilities(initRes)
	if err := c.Notify("notifications/initialized", nil); err != nil && c.stderrSink != nil {
		fmt.Fprintf(c.stderrSink, "[%s] warning: notifications/initialized failed: %v\n", name, err)
	}
	return c, nil
}

func (c *HTTPClient) getSessionID() string {
	c.sessMu.RLock()
	defer c.sessMu.RUnlock()
	return c.sessionID
}

func (c *HTTPClient) setSessionID(id string) {
	if id == "" {
		return
	}
	c.sessMu.Lock()
	c.sessionID = id
	c.sessMu.Unlock()
}

func (c *HTTPClient) getProtocolVersion() string {
	c.sessMu.RLock()
	defer c.sessMu.RUnlock()
	return c.protocolVersion
}

func (c *HTTPClient) setProtocolVersion(v string) {
	if v == "" {
		return
	}
	c.sessMu.Lock()
	c.protocolVersion = v
	c.sessMu.Unlock()
}

func (c *HTTPClient) applyHeaders(req *http.Request, includeProtocolVersion bool) {
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	for k, v := range c.headers {
		req.Header.Set(k, v)
	}
	if includeProtocolVersion {
		if pv := c.getProtocolVersion(); pv != "" && req.Header.Get("MCP-Protocol-Version") == "" {
			req.Header.Set("MCP-Protocol-Version", pv)
		}
	}
	if sid := c.getSessionID(); sid != "" {
		req.Header.Set("Mcp-Session-Id", sid)
	}
}

// Call sends a JSON-RPC 2.0 request via HTTP POST and decodes either application/json or text/event-stream.
func (c *HTTPClient) Call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	if c.dead.Load() {
		return nil, fmt.Errorf("remote server %q client is closed", c.name)
	}

	id := c.nextID.Add(1)
	rawID, _ := json.Marshal(id)

	var rawParams json.RawMessage
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			return nil, err
		}
		rawParams = b
	}

	payload, err := json.Marshal(&jsonrpc.Message{
		JSONRPC: jsonrpc.Version,
		ID:      rawID,
		Method:  method,
		Params:  rawParams,
	})
	if err != nil {
		return nil, err
	}

	callCtx, cancel := context.WithCancel(ctx)
	stopCancel := context.AfterFunc(c.baseCtx, cancel)
	defer func() {
		stopCancel()
		cancel()
	}()

	req, err := http.NewRequestWithContext(callCtx, http.MethodPost, c.url, bytes.NewReader(payload))
	if err != nil {
		return nil, fmt.Errorf("build request for %q: %w", c.name, sanitizeURLError(err))
	}
	sentSID := c.getSessionID()
	c.applyHeaders(req, method != "initialize")
	applyMCPMethodHeaders(req, method, rawParams)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("call remote %s.%s: %w", c.name, method, sanitizeURLError(err))
	}
	defer resp.Body.Close()

	if sid := resp.Header.Get("Mcp-Session-Id"); sid != "" {
		c.setSessionID(sid)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		// Only 4xx JSON-RPC errors represent client/protocol-level rejections (e.g. MCP 2026-07-28 HTTP 404 + -32601).
		// 5xx responses MUST remain infrastructure errors so the circuit breaker trips on unhealthy remote backends.
		if resp.StatusCode >= 400 && resp.StatusCode < 500 {
			var errRPC jsonrpc.Message
			if json.Unmarshal(bytes.TrimSpace(errBody), &errRPC) == nil && errRPC.Error != nil {
				if errRPC.Error.Code == jsonrpc.CodeMethodNotFound || resp.StatusCode != http.StatusNotFound {
					return nil, errRPC.Error
				}
			}
		}
		if resp.StatusCode == http.StatusNotFound && sentSID != "" {
			// Session expired on remote server before execution; mark dead so pool transparently reconnects.
			c.markDead()
			return nil, fmt.Errorf("%w: remote %s.%s HTTP 404: %s", errSessionExpired, c.name, method, strings.TrimSpace(string(errBody)))
		}
		return nil, fmt.Errorf("remote %s.%s HTTP %d: %s", c.name, method, resp.StatusCode, strings.TrimSpace(string(errBody)))
	}

	if resp.StatusCode == http.StatusAccepted || resp.StatusCode == http.StatusNoContent {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("remote %s.%s returned empty HTTP %d", c.name, method, resp.StatusCode)
	}

	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	var rpcMsg *jsonrpc.Message
	if strings.Contains(ct, "text/event-stream") {
		rpcMsg, err = readSSEResponse(resp.Body, id, jsonrpc.DefaultMaxMsgSize)
	} else {
		limited := io.LimitReader(resp.Body, jsonrpc.DefaultMaxMsgSize+1)
		bodyBytes, rErr := io.ReadAll(limited)
		if rErr != nil {
			return nil, fmt.Errorf("read response from %q: %w", c.name, rErr)
		}
		if len(bodyBytes) > jsonrpc.DefaultMaxMsgSize {
			return nil, fmt.Errorf("response from %q: %w", c.name, jsonrpc.ErrFrameTooLarge)
		}
		var m jsonrpc.Message
		if uErr := json.Unmarshal(bytes.TrimSpace(bodyBytes), &m); uErr != nil {
			return nil, fmt.Errorf("decode response from %q: %w", c.name, uErr)
		}
		rpcMsg = &m
	}
	if err != nil {
		return nil, fmt.Errorf("parse response from %q: %w", c.name, err)
	}
	if !rpcMsg.IsResponse() {
		return nil, fmt.Errorf("remote %s.%s returned invalid JSON-RPC response", c.name, method)
	}
	if rpcMsg.Error != nil {
		return nil, rpcMsg.Error
	}
	return rpcMsg.Result, nil
}

// Notify sends a JSON-RPC 2.0 notification via HTTP POST.
func (c *HTTPClient) Notify(method string, params any) error {
	if c.dead.Load() {
		return fmt.Errorf("remote server %q client is closed", c.name)
	}
	var rawParams json.RawMessage
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			return err
		}
		rawParams = b
	}
	payload, err := json.Marshal(&jsonrpc.Message{
		JSONRPC: jsonrpc.Version,
		Method:  method,
		Params:  rawParams,
	})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(c.baseCtx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	c.applyHeaders(req, true)
	applyMCPMethodHeaders(req, method, rawParams)
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return sanitizeURLError(err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("notify %s.%s HTTP %d", c.name, method, resp.StatusCode)
	}
	return nil
}

func readSSEResponse(r io.Reader, expectedID int64, maxBytes int) (*jsonrpc.Message, error) {
	lr := &io.LimitedReader{R: r, N: int64(maxBytes) + 1}
	br := bufio.NewReaderSize(lr, 64*1024)
	var dataLines []string

	tryFlush := func() (*jsonrpc.Message, bool) {
		if len(dataLines) == 0 {
			return nil, false
		}
		joined := strings.TrimSpace(strings.Join(dataLines, "\n"))
		dataLines = dataLines[:0]
		if joined == "" {
			return nil, false
		}
		var msg jsonrpc.Message
		if err := json.Unmarshal([]byte(joined), &msg); err != nil {
			return nil, false
		}
		if !msg.IsResponse() {
			return nil, false
		}
		var id int64
		if err := json.Unmarshal(msg.ID, &id); err == nil && id == expectedID {
			return &msg, true
		}
		return nil, false
	}

	for {
		line, err := br.ReadString('\n')
		trimmed := strings.TrimRight(line, "\r\n")
		if trimmed == "" {
			if msg, ok := tryFlush(); ok {
				return msg, nil
			}
		} else if strings.HasPrefix(trimmed, "data:") {
			val := strings.TrimPrefix(trimmed, "data:")
			val = strings.TrimPrefix(val, " ")
			dataLines = append(dataLines, val)
		}
		if err != nil {
			if msg, ok := tryFlush(); ok {
				return msg, nil
			}
			if errors.Is(err, io.EOF) {
				if lr.N <= 0 {
					return nil, jsonrpc.ErrFrameTooLarge
				}
				return nil, errors.New("SSE stream ended without matching JSON-RPC response")
			}
			return nil, err
		}
	}
}

func (c *HTTPClient) markDead() {
	c.closeOnce.Do(func() {
		c.closedByGateway.Store(true)
		c.dead.Store(true)
		c.baseCancel()
		if tr, ok := c.httpClient.Transport.(*http.Transport); ok {
			tr.CloseIdleConnections()
		}
		close(c.done)
	})
}

func (c *HTTPClient) Capabilities() ServerCapabilities { return c.caps }
func (c *HTTPClient) Done() <-chan struct{}            { return c.done }
func (c *HTTPClient) Alive() bool                      { return !c.dead.Load() }
func (c *HTTPClient) MemoryBytes() uint64              { return 0 }
func (c *HTTPClient) ClosedByGateway() bool            { return c.closedByGateway.Load() }

// Close marks the client closed, sends a best-effort session DELETE, and releases idle HTTP connections.
func (c *HTTPClient) Close() {
	c.closeOnce.Do(func() {
		c.closedByGateway.Store(true)
		c.dead.Store(true)
		c.baseCancel()
		if sid := c.getSessionID(); sid != "" {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			if req, err := http.NewRequestWithContext(ctx, http.MethodDelete, c.url, nil); err == nil {
				c.applyHeaders(req, true)
				if resp, dErr := c.httpClient.Do(req); dErr == nil {
					_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
					_ = resp.Body.Close()
				}
			}
			cancel()
		}
		if tr, ok := c.httpClient.Transport.(*http.Transport); ok {
			tr.CloseIdleConnections()
		}
		close(c.done)
	})
}

func sanitizeRemoteURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return raw
	}
	u.User = nil
	if u.RawQuery != "" {
		q := u.Query()
		keys := make([]string, 0, len(q))
		for k := range q {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			parts = append(parts, url.QueryEscape(k)+"=REDACTED")
		}
		u.RawQuery = strings.Join(parts, "&")
	}
	return u.String()
}

func sanitizeURLError(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) && ue != nil && ue.URL != "" {
		cp := *ue
		cp.URL = sanitizeRemoteURL(ue.URL)
		return &cp
	}
	return err
}

func normalizedURLHostPort(u *url.URL) (string, string) {
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		if strings.EqualFold(u.Scheme, "https") {
			port = "443"
		} else {
			port = "80"
		}
	}
	if ip := net.ParseIP(host); ip != nil {
		host = ip.String()
	}
	return strings.ToLower(host), port
}

// strictRemoteRedirect allows bounded same-host path redirects while blocking cross-host
// redirects (which would leak custom API key headers) and HTTPS->HTTP downgrades.
func strictRemoteRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 5 {
		return errors.New("stopped after 5 redirects")
	}
	orig := via[0].URL
	if strings.EqualFold(orig.Scheme, "https") && !strings.EqualFold(req.URL.Scheme, "https") {
		return errors.New("refusing HTTPS to HTTP redirect downgrade")
	}
	origHost, origPort := normalizedURLHostPort(orig)
	nextHost, nextPort := normalizedURLHostPort(req.URL)
	sameHostUpgrade := origHost == nextHost && strings.EqualFold(orig.Scheme, "http") && strings.EqualFold(req.URL.Scheme, "https") && origPort == "80" && nextPort == "443"
	if origHost != nextHost || (origPort != nextPort && !sameHostUpgrade) {
		return fmt.Errorf("refusing cross-host redirect from %s:%s to %s:%s", origHost, origPort, nextHost, nextPort)
	}
	return nil
}

func applyMCPMethodHeaders(req *http.Request, method string, rawParams json.RawMessage) {
	if method != "" {
		req.Header.Set("Mcp-Method", method)
	}
	if len(rawParams) == 0 {
		return
	}
	switch method {
	case "tools/call", "prompts/get":
		var p struct {
			Name string `json:"name"`
		}
		if json.Unmarshal(rawParams, &p) == nil && p.Name != "" && !strings.ContainsAny(p.Name, "\r\n") {
			req.Header.Set("Mcp-Name", p.Name)
		}
	case "resources/read":
		var p struct {
			URI string `json:"uri"`
		}
		if json.Unmarshal(rawParams, &p) == nil && p.URI != "" && !strings.ContainsAny(p.URI, "\r\n") {
			req.Header.Set("Mcp-Name", p.URI)
		}
	}
}
