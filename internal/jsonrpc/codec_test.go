package jsonrpc

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestReaderLargePayloadAndErrors(t *testing.T) {
	// 1. Payload > 64KB (would crash bufio.Scanner) should decode cleanly.
	bigText := strings.Repeat("a", 128*1024)
	var buf bytes.Buffer
	w := NewWriter(&buf)
	req, err := NewResponse([]byte("1"), map[string]string{"blob": bigText})
	if err != nil {
		t.Fatalf("NewResponse: %v", err)
	}
	if err := w.WriteMessage(req); err != nil {
		t.Fatalf("WriteMessage: %v", err)
	}

	r := NewReader(&buf)
	got, err := r.ReadMessage()
	if err != nil {
		t.Fatalf("ReadMessage failed on 128KB frame: %v", err)
	}
	if !strings.Contains(string(got.Result), bigText) {
		t.Fatalf("decoded payload mismatch")
	}

	// 2. Malformed line followed by valid line should recover cleanly.
	stream := strings.NewReader("npm notice stray stdout log\n" + `{"jsonrpc":"2.0","id":2,"method":"ping"}` + "\n")
	r2 := NewReader(stream)
	_, err = r2.ReadMessage()
	if !errors.Is(err, ErrMalformedJSON) {
		t.Fatalf("expected ErrMalformedJSON, got %v", err)
	}
	msg, err := r2.ReadMessage()
	if err != nil || msg.Method != "ping" {
		t.Fatalf("expected ping after stray line, got msg=%+v err=%v", msg, err)
	}

	// 3. Oversized frame should return ErrFrameTooLarge and still keep stream aligned.
	r3 := NewReader(strings.NewReader(strings.Repeat("x", 200) + "\n" + `{"jsonrpc":"2.0","id":3,"method":"ping"}` + "\n"))
	r3.SetMaxSize(64)
	_, err = r3.ReadMessage()
	if !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("expected ErrFrameTooLarge, got %v", err)
	}
	msg3, err := r3.ReadMessage()
	if err != nil || msg3.Method != "ping" {
		t.Fatalf("expected aligned ping after oversized frame, got msg=%+v err=%v", msg3, err)
	}
	_, err = r3.ReadMessage()
	if !errors.Is(err, io.EOF) {
		t.Fatalf("expected EOF, got %v", err)
	}
}

func TestWriterPreservesAngleBracketsAndAmpersands(t *testing.T) {
	var buf bytes.Buffer
	w := NewWriter(&buf)
	resp, err := NewResponse(json.RawMessage("1"), map[string]string{"html": "<a>1 & 2</a>"})
	if err != nil {
		t.Fatalf("NewResponse: %v", err)
	}
	if err := w.WriteMessage(resp); err != nil {
		t.Fatalf("WriteMessage: %v", err)
	}
	out := buf.String()
	if strings.Contains(out, `\u003c`) || strings.Contains(out, `\u0026`) || !strings.Contains(out, "<a>1 & 2</a>") {
		t.Fatalf("expected unescaped HTML characters, got: %s", out)
	}
}

func TestReaderStripsUTF8BOMAndIsRequest(t *testing.T) {
	bom := "\xEF\xBB\xBF" + `{"jsonrpc":"2.0","id":9,"method":"ping"}` + "\n"
	r := NewReader(strings.NewReader(bom))
	msg, err := r.ReadMessage()
	if err != nil {
		t.Fatalf("ReadMessage with BOM failed: %v", err)
	}
	if !msg.IsRequest() || msg.IsNotification() || msg.Method != "ping" {
		t.Fatalf("unexpected parsed message: %+v", msg)
	}
}
