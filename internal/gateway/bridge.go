package gateway

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/r3379722985-arch/mcplazy/internal/jsonrpc"
)

// BridgeOptions configures stdio-to-Streamable-HTTP bridging to a shared mcplazy daemon.
type BridgeOptions struct {
	Endpoint  string
	AuthToken string
	Client    *http.Client // optional override for testing
}

// NormalizeBridgeEndpoint appends /mcp when the target URL has no explicit path.
func NormalizeBridgeEndpoint(raw string) (string, error) {
	u, err := url.ParseRequestURI(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", fmt.Errorf("invalid daemon url %q (expected http:// or https://)", raw)
	}
	if u.Path == "" || u.Path == "/" {
		u.Path = "/mcp"
	}
	return u.String(), nil
}

// ServeBridge bridges stdio JSON-RPC messages (in/out) to a remote Streamable HTTP MCP daemon.
func ServeBridge(ctx context.Context, in io.Reader, out io.Writer, opts BridgeOptions) error {
	endpoint, err := NormalizeBridgeEndpoint(opts.Endpoint)
	if err != nil {
		return err
	}

	httpClient := opts.Client
	ownClient := httpClient == nil
	if ownClient {
		httpClient = &http.Client{
			Transport: &http.Transport{
				Proxy:               http.ProxyFromEnvironment,
				MaxIdleConns:        16,
				MaxIdleConnsPerHost: 16,
				IdleConnTimeout:     90 * time.Second,
			},
			CheckRedirect: strictBridgeRedirect,
		}
	}

	bridgeCtx, bridgeCancel := context.WithCancel(ctx)
	defer bridgeCancel()

	reader := jsonrpc.NewReader(in)
	writer := jsonrpc.NewWriter(out)

	var sessMu sync.RWMutex
	var sessionID string
	var protocolVersion string
	getSID := func() string {
		sessMu.RLock()
		defer sessMu.RUnlock()
		return sessionID
	}
	setSID := func(id string) {
		if id == "" {
			return
		}
		sessMu.Lock()
		sessionID = id
		sessMu.Unlock()
	}
	clearSID := func() {
		sessMu.Lock()
		sessionID = ""
		sessMu.Unlock()
	}
	getProto := func() string {
		sessMu.RLock()
		defer sessMu.RUnlock()
		return protocolVersion
	}
	setProto := func(v string) {
		v = strings.TrimSpace(v)
		if v == "" {
			return
		}
		sessMu.Lock()
		protocolVersion = v
		sessMu.Unlock()
	}

	type cancelEntry struct {
		seq    uint64
		cancel context.CancelFunc
	}
	var inFlightMu sync.Mutex
	var inFlightSeq uint64
	inFlight := make(map[string]cancelEntry)
	registerCancel := func(rawID json.RawMessage, cancel context.CancelFunc) (string, uint64) {
		key := canonicalIDKey(rawID)
		if key == "" {
			return "", 0
		}
		inFlightMu.Lock()
		inFlightSeq++
		seq := inFlightSeq
		inFlight[key] = cancelEntry{seq: seq, cancel: cancel}
		inFlightMu.Unlock()
		return key, seq
	}
	unregisterCancel := func(key string, seq uint64) {
		if key == "" {
			return
		}
		inFlightMu.Lock()
		if cur, ok := inFlight[key]; ok && cur.seq == seq {
			delete(inFlight, key)
		}
		inFlightMu.Unlock()
	}
	cancelByID := func(rawID json.RawMessage) bool {
		key := canonicalIDKey(rawID)
		if key == "" {
			return false
		}
		inFlightMu.Lock()
		entry := inFlight[key]
		inFlightMu.Unlock()
		if entry.cancel != nil {
			entry.cancel()
			return true
		}
		return false
	}

	type readResult struct {
		msg *jsonrpc.Message
		err error
	}
	msgCh := make(chan readResult)
	go func() {
		defer close(msgCh)
		for {
			msg, rErr := reader.ReadMessage()
			select {
			case msgCh <- readResult{msg: msg, err: rErr}:
			case <-bridgeCtx.Done():
				return
			}
			if rErr != nil && !errors.Is(rErr, jsonrpc.ErrMalformedJSON) && !errors.Is(rErr, jsonrpc.ErrFrameTooLarge) {
				return
			}
		}
	}()

	forward := func(reqCtx context.Context, msg *jsonrpc.Message) *jsonrpc.Message {
		payload, mErr := json.Marshal(msg)
		if mErr != nil {
			if msg.IsNotification() {
				return nil
			}
			return jsonrpc.NewErrorResponse(msg.ID, jsonrpc.CodeInternalError, mErr.Error())
		}

		for attempt := 0; attempt < 2; attempt++ {
			req, rErr := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader(payload))
			if rErr != nil {
				if msg.IsNotification() {
					return nil
				}
				return jsonrpc.NewErrorResponse(msg.ID, jsonrpc.CodeInternalError, rErr.Error())
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Accept", "application/json, text/event-stream")
			if msg.Method != "" {
				req.Header.Set("Mcp-Method", msg.Method)
			}
			if len(msg.Params) > 0 {
				switch msg.Method {
				case "tools/call", "prompts/get":
					var np struct {
						Name string `json:"name"`
					}
					if json.Unmarshal(msg.Params, &np) == nil && np.Name != "" && !strings.ContainsAny(np.Name, "\r\n") {
						req.Header.Set("Mcp-Name", np.Name)
					}
				case "resources/read":
					var up struct {
						URI string `json:"uri"`
					}
					if json.Unmarshal(msg.Params, &up) == nil && up.URI != "" && !strings.ContainsAny(up.URI, "\r\n") {
						req.Header.Set("Mcp-Name", up.URI)
					}
				}
			}
			if opts.AuthToken != "" {
				req.Header.Set("Authorization", "Bearer "+opts.AuthToken)
			}
			if msg.Method != "initialize" {
				if pv := getProto(); pv != "" {
					req.Header.Set("MCP-Protocol-Version", pv)
				}
			}
			sentSID := getSID()
			if sentSID != "" {
				req.Header.Set("Mcp-Session-Id", sentSID)
			}

			resp, dErr := httpClient.Do(req)
			if dErr != nil {
				if msg.IsNotification() || msg.IsResponse() || reqCtx.Err() != nil {
					return nil
				}
				return jsonrpc.NewErrorResponse(msg.ID, jsonrpc.CodeInternalError, "daemon request failed: "+sanitizeBridgeURLError(dErr).Error())
			}

			if sid := resp.Header.Get("Mcp-Session-Id"); sid != "" {
				setSID(sid)
			}

			// If daemon restarted and rejected our stale Mcp-Session-Id with 404 before execution,
			// clear the stale session ID and seamlessly retry once.
			// Distinguish MCP 2026-07-28 HTTP 404 + JSON-RPC -32601 (unimplemented method) from session expiry.
			if resp.StatusCode == http.StatusNotFound && sentSID != "" {
				errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
				_ = resp.Body.Close()
				var errRPC jsonrpc.Message
				if json.Unmarshal(bytes.TrimSpace(errBody), &errRPC) == nil && errRPC.Error != nil && errRPC.Error.Code == jsonrpc.CodeMethodNotFound {
					if msg.IsNotification() || msg.IsResponse() {
						return nil
					}
					errRPC.ID = msg.ID
					return &errRPC
				}
				clearSID()
				if attempt == 0 {
					continue
				}
				if msg.IsNotification() || msg.IsResponse() {
					return nil
				}
				return jsonrpc.NewErrorResponse(msg.ID, jsonrpc.CodeInternalError, "daemon HTTP 404: session expired")
			}

			if msg.IsNotification() || msg.IsResponse() {
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
				_ = resp.Body.Close()
				return nil
			}
			if resp.StatusCode == http.StatusAccepted || resp.StatusCode == http.StatusNoContent {
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
				_ = resp.Body.Close()
				return jsonrpc.NewErrorResponse(msg.ID, jsonrpc.CodeInternalError, fmt.Sprintf("daemon returned empty HTTP %d for request", resp.StatusCode))
			}

			if resp.StatusCode < 200 || resp.StatusCode >= 300 {
				errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
				_ = resp.Body.Close()
				return jsonrpc.NewErrorResponse(msg.ID, jsonrpc.CodeInternalError, fmt.Sprintf("daemon HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(errBody))))
			}

			ct := strings.ToLower(resp.Header.Get("Content-Type"))
			if strings.Contains(ct, "text/event-stream") {
				sseMsg, sErr := readSSEResponseForID(resp.Body, msg.ID, jsonrpc.DefaultMaxMsgSize)
				_ = resp.Body.Close()
				if sErr != nil {
					if errors.Is(sErr, jsonrpc.ErrFrameTooLarge) {
						return jsonrpc.NewErrorResponse(msg.ID, jsonrpc.CodeParseError, sErr.Error())
					}
					return jsonrpc.NewErrorResponse(msg.ID, jsonrpc.CodeInternalError, sErr.Error())
				}
				if msg.Method == "initialize" {
					setProto(extractNegotiatedProtocolVersion(sseMsg))
				}
				return sseMsg
			}

			bodyBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, jsonrpc.DefaultMaxMsgSize+1))
			_ = resp.Body.Close()
			if readErr != nil {
				return jsonrpc.NewErrorResponse(msg.ID, jsonrpc.CodeInternalError, readErr.Error())
			}
			if len(bodyBytes) > jsonrpc.DefaultMaxMsgSize {
				return jsonrpc.NewErrorResponse(msg.ID, jsonrpc.CodeParseError, jsonrpc.ErrFrameTooLarge.Error())
			}
			var outMsg jsonrpc.Message
			if uErr := json.Unmarshal(bytes.TrimSpace(bodyBytes), &outMsg); uErr != nil {
				return jsonrpc.NewErrorResponse(msg.ID, jsonrpc.CodeInternalError, "invalid daemon response: "+uErr.Error())
			}
			if msg.Method == "initialize" {
				setProto(extractNegotiatedProtocolVersion(&outMsg))
			}
			return &outMsg
		}
		return nil
	}

	var wg sync.WaitGroup
	defer func() {
		bridgeCancel()
		wg.Wait()
		if sid := getSID(); sid != "" {
			delCtx, cancel := context.WithTimeout(context.Background(), time.Second)
			if req, dErr := http.NewRequestWithContext(delCtx, http.MethodDelete, endpoint, nil); dErr == nil {
				req.Header.Set("Mcp-Session-Id", sid)
				if pv := getProto(); pv != "" {
					req.Header.Set("MCP-Protocol-Version", pv)
				}
				if opts.AuthToken != "" {
					req.Header.Set("Authorization", "Bearer "+opts.AuthToken)
				}
				if resp, rErr := httpClient.Do(req); rErr == nil {
					_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
					_ = resp.Body.Close()
				}
			}
			cancel()
		}
		if ownClient {
			if tr, ok := httpClient.Transport.(*http.Transport); ok {
				tr.CloseIdleConnections()
			}
		}
	}()

	for {
		select {
		case <-bridgeCtx.Done():
			return ctx.Err()
		case res, ok := <-msgCh:
			if !ok {
				return nil
			}
			if res.err != nil {
				if errors.Is(res.err, io.EOF) {
					return nil
				}
				if errors.Is(res.err, jsonrpc.ErrMalformedJSON) || errors.Is(res.err, jsonrpc.ErrFrameTooLarge) {
					_ = writer.WriteMessage(jsonrpc.NewErrorResponse(nil, jsonrpc.CodeParseError, res.err.Error()))
					continue
				}
				return res.err
			}

			if res.msg.IsNotification() && res.msg.Method == "notifications/cancelled" {
				if reqID, ok := extractCancelledRequestID(res.msg.Params); ok {
					cancelByID(reqID)
				}
				continue
			}

			// Process initialize synchronously so sessionID and protocolVersion are captured before subsequent calls.
			if res.msg.Method == "initialize" {
				if resp := forward(bridgeCtx, res.msg); resp != nil && bridgeCtx.Err() == nil {
					_ = writer.WriteMessage(resp)
				}
				continue
			}

			reqCtx := bridgeCtx
			var reqCancel context.CancelFunc
			var idKey string
			var idSeq uint64
			if res.msg.IsRequest() {
				reqCtx, reqCancel = context.WithCancel(bridgeCtx)
				idKey, idSeq = registerCancel(res.msg.ID, reqCancel)
			}

			wg.Add(1)
			go func(m *jsonrpc.Message, rCtx context.Context, rCancel context.CancelFunc, key string, seq uint64) {
				defer wg.Done()
				if rCancel != nil {
					defer func() {
						unregisterCancel(key, seq)
						rCancel()
					}()
				}
				if resp := forward(rCtx, m); resp != nil && rCtx.Err() == nil && bridgeCtx.Err() == nil {
					_ = writer.WriteMessage(resp)
				}
			}(res.msg, reqCtx, reqCancel, idKey, idSeq)
		}
	}
}

func readSSEResponseForID(r io.Reader, expectedRawID json.RawMessage, maxBytes int) (*jsonrpc.Message, error) {
	lr := &io.LimitedReader{R: r, N: int64(maxBytes) + 1}
	br := bufio.NewReaderSize(lr, 64*1024)
	var dataLines []string
	wantTrim := bytes.TrimSpace(expectedRawID)

	flush := func() (*jsonrpc.Message, bool) {
		if len(dataLines) == 0 {
			return nil, false
		}
		joined := strings.TrimSpace(strings.Join(dataLines, "\n"))
		dataLines = dataLines[:0]
		if joined == "" {
			return nil, false
		}
		var msg jsonrpc.Message
		if err := json.Unmarshal([]byte(joined), &msg); err != nil || !msg.IsResponse() {
			return nil, false
		}
		if len(wantTrim) > 0 {
			gotTrim := bytes.TrimSpace(msg.ID)
			if !bytes.Equal(gotTrim, wantTrim) {
				return nil, false
			}
		}
		return &msg, true
	}
	for {
		line, err := br.ReadString('\n')
		trimmed := strings.TrimRight(line, "\r\n")
		if trimmed == "" {
			if msg, ok := flush(); ok {
				return msg, nil
			}
		} else if strings.HasPrefix(trimmed, "data:") {
			dataLines = append(dataLines, strings.TrimPrefix(strings.TrimPrefix(trimmed, "data:"), " "))
		}
		if err != nil {
			if msg, ok := flush(); ok {
				return msg, nil
			}
			if errors.Is(err, io.EOF) && lr.N <= 0 {
				return nil, jsonrpc.ErrFrameTooLarge
			}
			return nil, errors.New("daemon SSE stream ended without matching response")
		}
	}
}

func extractNegotiatedProtocolVersion(resp *jsonrpc.Message) string {
	if resp == nil || resp.Error != nil || len(bytes.TrimSpace(resp.Result)) == 0 {
		return ""
	}
	var out struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	if err := json.Unmarshal(resp.Result, &out); err != nil {
		return ""
	}
	return strings.TrimSpace(out.ProtocolVersion)
}

func strictBridgeRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 5 {
		return errors.New("stopped after 5 redirects")
	}
	orig := via[0].URL
	if strings.EqualFold(orig.Scheme, "https") && !strings.EqualFold(req.URL.Scheme, "https") {
		return errors.New("refusing HTTPS to HTTP redirect downgrade")
	}
	oHost, oPort := normalizeHostPort(strings.ToLower(orig.Scheme), orig.Host)
	nHost, nPort := normalizeHostPort(strings.ToLower(req.URL.Scheme), req.URL.Host)
	sameHostUpgrade := oHost == nHost && strings.EqualFold(orig.Scheme, "http") && strings.EqualFold(req.URL.Scheme, "https") && oPort == "80" && nPort == "443"
	if oHost != nHost || (oPort != nPort && !sameHostUpgrade) {
		return fmt.Errorf("refusing cross-host bridge redirect from %s:%s to %s:%s", oHost, oPort, nHost, nPort)
	}
	return nil
}

func sanitizeBridgeURLError(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) && ue != nil && ue.URL != "" {
		cp := *ue
		cp.URL = sanitizeTargetURL(ue.URL)
		return &cp
	}
	return err
}
