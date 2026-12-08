package gateway

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

var (
	errApprovalTimeout = errors.New("human approval timed out")
	errApprovalClosed  = errors.New("gateway closed while awaiting approval")
)

// PendingApproval represents an in-flight tool call parked at the HITL approval gate.
type PendingApproval struct {
	ID          string    `json:"id"`
	Profile     string    `json:"profile,omitempty"`
	Server      string    `json:"server"`
	Tool        string    `json:"tool"`
	ToolHash    string    `json:"tool_hash,omitempty"`
	ArgsPreview string    `json:"args_preview,omitempty"`
	ArgsJSON    string    `json:"args_json,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	ExpiresAt   time.Time `json:"expires_at"`
}

// ApprovalDecision carries an operator's interactive decision for a pending tool call.
type ApprovalDecision struct {
	Allow      bool
	Reason     string
	EditedArgs json.RawMessage
}

type approvalWaiter struct {
	meta PendingApproval
	ch   chan ApprovalDecision
}

// ApprovalManager coordinates parked HITL tool approval requests with cancellation and timeout safety.
type ApprovalManager struct {
	mu       sync.Mutex
	pending  map[string]*approvalWaiter
	closeCh  chan struct{}
	closed   bool
	onChange func()
}

func newApprovalManager(onChange func()) *ApprovalManager {
	return &ApprovalManager{
		pending:  make(map[string]*approvalWaiter),
		closeCh:  make(chan struct{}),
		onChange: onChange,
	}
}

func (m *ApprovalManager) notify() {
	if m.onChange != nil {
		m.onChange()
	}
}

func newApprovalID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return "apr_" + hex.EncodeToString(b[:])
}

// Request parks the caller until an operator decides, ctx cancels, timeout elapses, or the gateway closes.
func (m *ApprovalManager) Request(ctx context.Context, meta PendingApproval, timeout time.Duration) (ApprovalDecision, error) {
	if timeout <= 0 {
		timeout = 120 * time.Second
	}
	now := time.Now().UTC()
	meta.ID = newApprovalID()
	meta.CreatedAt = now
	meta.ExpiresAt = now.Add(timeout)

	w := &approvalWaiter{
		meta: meta,
		ch:   make(chan ApprovalDecision, 1),
	}

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return ApprovalDecision{}, errApprovalClosed
	}
	m.pending[meta.ID] = w
	m.mu.Unlock()
	m.notify()

	cleanup := func() {
		m.mu.Lock()
		_, existed := m.pending[meta.ID]
		delete(m.pending, meta.ID)
		m.mu.Unlock()
		if existed {
			m.notify()
		}
	}

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case dec := <-w.ch:
		cleanup()
		return dec, nil
	case <-ctx.Done():
		cleanup()
		return ApprovalDecision{}, ctx.Err()
	case <-timer.C:
		cleanup()
		return ApprovalDecision{}, errApprovalTimeout
	case <-m.closeCh:
		cleanup()
		return ApprovalDecision{}, errApprovalClosed
	}
}

// Decide resolves a pending approval request by ID.
func (m *ApprovalManager) Decide(id string, allow bool, reason string, editedArgs json.RawMessage) error {
	cleanID := strings.TrimSpace(id)
	if cleanID == "" {
		return errors.New("approval id is required")
	}
	m.mu.Lock()
	w, ok := m.pending[cleanID]
	if !ok {
		m.mu.Unlock()
		return fmt.Errorf("approval %q not found or already resolved", cleanID)
	}
	delete(m.pending, cleanID)
	m.mu.Unlock()

	w.ch <- ApprovalDecision{
		Allow:      allow,
		Reason:     strings.TrimSpace(reason),
		EditedArgs: editedArgs,
	}
	m.notify()
	return nil
}

// Pending returns a snapshot of currently parked approvals ordered oldest-first.
func (m *ApprovalManager) Pending() []PendingApproval {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.pending) == 0 {
		return make([]PendingApproval, 0)
	}
	out := make([]PendingApproval, 0, len(m.pending))
	for _, w := range m.pending {
		out = append(out, w.meta)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.Before(out[j].CreatedAt)
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// Close unblocks all parked approval waiters cleanly on gateway shutdown.
func (m *ApprovalManager) Close() {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	m.closed = true
	m.pending = make(map[string]*approvalWaiter)
	close(m.closeCh)
	m.mu.Unlock()
}
