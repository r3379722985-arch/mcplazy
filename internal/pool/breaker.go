package pool

import (
	"fmt"
	"time"
)

// CircuitState represents the circuit breaker state for a downstream server.
type CircuitState string

const (
	CircuitClosed   CircuitState = "closed"
	CircuitOpen     CircuitState = "open"
	CircuitHalfOpen CircuitState = "half_open"
)

type circuitBreaker struct {
	state               CircuitState
	consecutiveFailures int
	openUntil           time.Time
	probeInFlight       bool
	trips               int64
}

func newCircuitBreaker() circuitBreaker {
	return circuitBreaker{state: CircuitClosed}
}

// allow checks whether a call may proceed under the circuit breaker.
// Caller must hold managedServer.mu.
func (b *circuitBreaker) allow(serverName string, now time.Time, threshold int) (isProbe bool, err error) {
	if threshold < 0 {
		return false, nil
	}
	switch b.state {
	case CircuitClosed, "":
		b.state = CircuitClosed
		return false, nil
	case CircuitOpen:
		if now.Before(b.openUntil) {
			retryIn := b.openUntil.Sub(now).Round(time.Millisecond)
			return false, fmt.Errorf("circuit breaker open for server %q (retry in %s)", serverName, retryIn)
		}
		b.state = CircuitHalfOpen
		b.probeInFlight = true
		return true, nil
	case CircuitHalfOpen:
		if b.probeInFlight {
			return false, fmt.Errorf("circuit breaker half-open for server %q (probe in flight)", serverName)
		}
		b.probeInFlight = true
		return true, nil
	default:
		return false, nil
	}
}

func (b *circuitBreaker) onSuccess(isProbe bool) {
	b.state = CircuitClosed
	b.consecutiveFailures = 0
	b.openUntil = time.Time{}
	if isProbe {
		b.probeInFlight = false
	}
}

func (b *circuitBreaker) onInfraFailure(now time.Time, threshold int, cooldown time.Duration, isProbe bool) {
	if isProbe {
		b.probeInFlight = false
	}
	if threshold < 0 {
		return
	}
	b.consecutiveFailures++
	if isProbe || b.consecutiveFailures >= threshold {
		b.state = CircuitOpen
		b.openUntil = now.Add(cooldown)
		b.trips++
	}
}

func (b *circuitBreaker) onCancel(isProbe bool) {
	if isProbe {
		b.probeInFlight = false
	}
}

func (b *circuitBreaker) reset() {
	b.state = CircuitClosed
	b.consecutiveFailures = 0
	b.openUntil = time.Time{}
	b.probeInFlight = false
}

func (b *circuitBreaker) snapshot(now time.Time) (CircuitState, int64, *time.Time) {
	st := b.state
	if st == "" {
		st = CircuitClosed
	}
	if st == CircuitOpen && !now.Before(b.openUntil) {
		return CircuitHalfOpen, b.trips, nil
	}
	var until *time.Time
	if st == CircuitOpen && !b.openUntil.IsZero() {
		t := b.openUntil
		until = &t
	}
	return st, b.trips, until
}
