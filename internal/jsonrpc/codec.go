package jsonrpc

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
)

const (
	Version           = "2.0"
	DefaultMaxMsgSize = 32 << 20 // 32 MiB
)

// Standard JSON-RPC 2.0 error codes.
const (
	CodeParseError     = -32700
	CodeInvalidRequest = -32600
	CodeMethodNotFound = -32601
	CodeInvalidParams  = -32602
	CodeInternalError  = -32603

	// MCP 2026-07-28 specification error codes.
	CodeHeaderMismatch             = -32020
	CodeMissingClientCapability    = -32021
	CodeUnsupportedProtocolVersion = -32022
)

// Sentinel errors distinguishing framing/decode failures from underlying I/O errors.
var (
	ErrMalformedJSON = errors.New("malformed jsonrpc message")
	ErrFrameTooLarge = errors.New("jsonrpc frame exceeds max size")
)

// Error represents a JSON-RPC 2.0 error object.
type Error struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
}

func (e *Error) Error() string {
	return fmt.Sprintf("jsonrpc error %d: %s", e.Code, e.Message)
}

// Message represents a JSON-RPC 2.0 request, notification, or response.
type Message struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *Error          `json:"error,omitempty"`
}

// IsNotification returns true if the message has a method and no id.
func (m *Message) IsNotification() bool {
	return m.Method != "" && len(bytes.TrimSpace(m.ID)) == 0
}

// IsRequest returns true if the message has both a method and a non-empty id.
func (m *Message) IsRequest() bool {
	return m.Method != "" && len(bytes.TrimSpace(m.ID)) > 0
}

// IsResponse returns true if the message has no method and carries a result or error.
func (m *Message) IsResponse() bool {
	return m.Method == "" && (len(m.Result) > 0 || m.Error != nil)
}

// MarshalNoEscape encodes v as compact JSON without escaping '<', '>', or '&'.
func MarshalNoEscape(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// NewResponse builds a JSON-RPC 2.0 success response.
func NewResponse(id json.RawMessage, result any) (*Message, error) {
	raw, err := MarshalNoEscape(result)
	if err != nil {
		return nil, err
	}
	return &Message{
		JSONRPC: Version,
		ID:      id,
		Result:  raw,
	}, nil
}

// NewErrorResponse builds a JSON-RPC 2.0 error response.
// Per JSON-RPC 2.0, an unknown id is serialized as null.
func NewErrorResponse(id json.RawMessage, code int, msg string) *Message {
	return NewErrorResponseWithData(id, code, msg, nil)
}

// NewErrorResponseWithData builds a JSON-RPC 2.0 error response with optional structured error data.
func NewErrorResponseWithData(id json.RawMessage, code int, msg string, data any) *Message {
	if len(bytes.TrimSpace(id)) == 0 {
		id = json.RawMessage("null")
	}
	var rawData json.RawMessage
	if data != nil {
		if b, err := MarshalNoEscape(data); err == nil {
			rawData = b
		}
	}
	return &Message{
		JSONRPC: Version,
		ID:      id,
		Error: &Error{
			Code:    code,
			Message: msg,
			Data:    rawData,
		},
	}
}

// Reader reads newline-delimited JSON-RPC messages with bounded memory and no 64KB scanner cap.
type Reader struct {
	br      *bufio.Reader
	maxSize int
}

// NewReader creates an NDJSON reader with a 32 MiB default frame cap.
func NewReader(r io.Reader) *Reader {
	return &Reader{
		br:      bufio.NewReaderSize(r, 64*1024),
		maxSize: DefaultMaxMsgSize,
	}
}

// SetMaxSize overrides the maximum single-frame byte size.
func (r *Reader) SetMaxSize(n int) {
	if n > 0 {
		r.maxSize = n
	}
}

// readLine reads a single '\n'-terminated line while enforcing maxSize before unbounded allocation.
func (r *Reader) readLine() ([]byte, error) {
	var buf []byte
	oversized := false
	for {
		chunk, err := r.br.ReadSlice('\n')
		if !oversized {
			if len(buf)+len(chunk) > r.maxSize {
				oversized = true
				buf = nil
			} else {
				buf = append(buf, chunk...)
			}
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if oversized {
			if err != nil && !errors.Is(err, io.EOF) {
				return nil, err
			}
			return nil, fmt.Errorf("%w (%d bytes)", ErrFrameTooLarge, r.maxSize)
		}
		return buf, err
	}
}

// ReadMessage reads the next non-empty NDJSON line and unmarshals it.
func (r *Reader) ReadMessage() (*Message, error) {
	for {
		line, err := r.readLine()
		if errors.Is(err, ErrFrameTooLarge) {
			return nil, err
		}
		trimmed := bytes.TrimSpace(bytes.TrimPrefix(line, []byte{0xEF, 0xBB, 0xBF}))
		if len(trimmed) > 0 {
			var msg Message
			if uErr := json.Unmarshal(trimmed, &msg); uErr != nil {
				return nil, fmt.Errorf("%w: %v", ErrMalformedJSON, uErr)
			}
			return &msg, nil
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil, io.EOF
			}
			return nil, err
		}
	}
}

// Writer writes newline-delimited JSON-RPC messages safely from multiple goroutines.
type Writer struct {
	mu sync.Mutex
	w  io.Writer
}

// NewWriter creates a thread-safe NDJSON writer.
func NewWriter(w io.Writer) *Writer {
	return &Writer{w: w}
}

// WriteMessage marshals and writes a single JSON-RPC frame terminated by '\n'.
func (w *Writer) WriteMessage(msg *Message) error {
	out := msg
	if msg.JSONRPC == "" {
		cp := *msg
		cp.JSONRPC = Version
		out = &cp
	}
	data, err := MarshalNoEscape(out)
	if err != nil {
		return err
	}
	data = append(data, '\n')

	w.mu.Lock()
	defer w.mu.Unlock()
	_, err = w.w.Write(data)
	return err
}
