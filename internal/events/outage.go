package events

import (
	"sync"
	"time"

	"github.com/godovdm/vpn-monitor/internal/clock"
)

type outagePair struct {
	category   string
	isRecovery bool
}

var outagePairs = map[string]outagePair{
	TypeOutboundDown: {
		category:   "outbound",
		isRecovery: false,
	},
	TypeOutboundRecovered: {
		category:   "outbound",
		isRecovery: true,
	},
	TypeEndpointDown: {
		category:   "endpoint",
		isRecovery: false,
	},
	TypeEndpointRecovered: {
		category:   "endpoint",
		isRecovery: true,
	},
	TypeCanaryDown: {
		category:   "canary",
		isRecovery: false,
	},
	TypeCanaryRecovered: {
		category:   "canary",
		isRecovery: true,
	},
	TypeRouterOffline: {
		category:   "router",
		isRecovery: false,
	},
	TypeRouterOnline: {
		category:   "router",
		isRecovery: true,
	},
	TypeVPNDown: {
		category:   "vpn",
		isRecovery: false,
	},
	TypeVPNUp: {
		category:   "vpn",
		isRecovery: true,
	},
}

// OutageTracker tracks active outage start times so recovery events can report
// the elapsed outage duration using an injectable Clock.
type OutageTracker struct {
	mu       sync.Mutex
	clock    clock.Clock
	failures map[string]time.Time
}

// NewOutageTracker creates an OutageTracker backed by clk (defaults to RealClock).
func NewOutageTracker(clk clock.Clock) *OutageTracker {
	if clk == nil {
		clk = clock.NewReal()
	}

	return &OutageTracker{
		mu:       sync.Mutex{},
		clock:    clk,
		failures: map[string]time.Time{},
	}
}

// RecordFailure marks key as failing starting at clk.Now() if not already active.
func (t *OutageTracker) RecordFailure(key string) time.Time {
	return t.RecordFailureAt(
		key,
		t.clock.Now(),
	)
}

// RecordFailureAt marks key as failing starting at at if not already active.
// Returns the effective failure start timestamp.
func (t *OutageTracker) RecordFailureAt(
	key string,
	at time.Time,
) time.Time {
	if at.IsZero() {
		at = t.clock.Now()
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	if existing, ok := t.failures[key]; ok {
		return existing
	}

	t.failures[key] = at
	return at
}

// Resolve clears an active outage for key and returns its elapsed duration at clk.Now().
func (t *OutageTracker) Resolve(key string) (time.Duration, bool) {
	return t.ResolveAt(
		key,
		t.clock.Now(),
	)
}

// ResolveAt clears an active outage for key and returns its elapsed duration at at.
func (t *OutageTracker) ResolveAt(
	key string,
	at time.Time,
) (time.Duration, bool) {
	if at.IsZero() {
		at = t.clock.Now()
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	startedAt, ok := t.failures[key]
	if !ok {
		return 0, false
	}

	delete(
		t.failures,
		key,
	)

	dur := at.Sub(startedAt)
	if dur < 0 {
		dur = 0
	}

	return dur, true
}

// ActiveDuration returns the elapsed duration of an ongoing outage for key.
func (t *OutageTracker) ActiveDuration(key string) (time.Duration, bool) {
	now := t.clock.Now()

	t.mu.Lock()
	defer t.mu.Unlock()

	startedAt, ok := t.failures[key]
	if !ok {
		return 0, false
	}

	dur := now.Sub(startedAt)
	if dur < 0 {
		dur = 0
	}

	return dur, true
}

// Apply updates outage tracking for event and populates Duration on recovery events
// when the caller has not already specified one.
func (t *OutageTracker) Apply(event Event) Event {
	pair, ok := outagePairs[event.Type]
	if !ok {
		return event
	}

	key := pair.category + ":" + event.Target
	if !pair.isRecovery {
		t.RecordFailureAt(
			key,
			event.Timestamp,
		)
		return event
	}

	dur, hadOutage := t.ResolveAt(
		key,
		event.Timestamp,
	)
	if hadOutage && event.Duration == 0 && dur > 0 {
		event.Duration = dur
	}

	return event
}
