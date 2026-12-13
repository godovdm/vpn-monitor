package router

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/godovdm/vpn-monitor/internal/clock"
	"github.com/godovdm/vpn-monitor/internal/events"
)

const (
	defaultSlowThreshold    = 500 * time.Millisecond
	consecutiveFailuresDead = 2
)

// MonitorConfig tunes Outbound delay polling and classification thresholds.
type MonitorConfig struct {
	DelayTestURL  string
	DelayTimeout  time.Duration
	SlowThreshold time.Duration
}

type outboundState struct {
	outbound  Outbound
	deadSince time.Time
}

// Monitor periodically probes router Outbounds via Clash API, applies anti-flapping,
// tracks OFFLINE/ONLINE degradation, and emits state-transition Events.
type Monitor struct {
	client *Client
	cfg    MonitorConfig
	store  events.Store
	clock  clock.Clock

	mu             sync.RWMutex
	hasInitialized bool
	offlineSince   time.Time
	outbounds      map[string]*outboundState
	snapshot       Snapshot
}

// NewMonitor constructs a router Outbound Monitor.
func NewMonitor(
	client *Client,
	cfg MonitorConfig,
	store events.Store,
	clk clock.Clock,
) *Monitor {
	if cfg.DelayTestURL == "" {
		cfg.DelayTestURL = defaultDelayTestURL
	}
	if cfg.DelayTimeout <= 0 {
		cfg.DelayTimeout = defaultDelayTimeout
	}
	if cfg.SlowThreshold <= 0 {
		cfg.SlowThreshold = defaultSlowThreshold
	}

	return &Monitor{
		client:         client,
		cfg:            cfg,
		store:          store,
		clock:          clk,
		mu:             sync.RWMutex{},
		hasInitialized: false,
		offlineSince:   time.Time{},
		outbounds:      map[string]*outboundState{},
		snapshot: Snapshot{
			State:     StateOffline,
			ClashURL:  client.BaseURL(),
			Outbounds: []Outbound{},
			LastError: "",
			UpdatedAt: clk.Now(),
		},
	}
}

// Client returns the underlying Clash API client.
func (m *Monitor) Client() *Client {
	return m.client
}

// Snapshot returns the most recently collected router snapshot.
func (m *Monitor) Snapshot() Snapshot {
	m.mu.RLock()
	defer m.mu.RUnlock()

	return cloneSnapshot(m.snapshot)
}

type delayCheckResult struct {
	proxy   Proxy
	delayMs int
	err     error
}

// Poll queries Clash API /proxies and /proxies/{name}/delay, updates state, and emits Events.
func (m *Monitor) Poll(ctx context.Context) Snapshot {
	proxies, err := m.client.Proxies(ctx)
	if err != nil {
		return m.recordOffline(err)
	}

	targets := filterMonitoredProxies(proxies)
	results := make(
		[]delayCheckResult,
		len(targets),
	)

	var wg sync.WaitGroup
	for i, proxy := range targets {
		wg.Add(1)
		go func(
			idx int,
			p Proxy,
		) {
			defer wg.Done()

			delayMs, delayErr := m.client.ProxyDelay(
				ctx,
				p.Name,
				m.cfg.DelayTestURL,
				m.cfg.DelayTimeout,
			)
			results[idx] = delayCheckResult{
				proxy:   p,
				delayMs: delayMs,
				err:     delayErr,
			}
		}(
			i,
			proxy,
		)
	}
	wg.Wait()

	return m.recordOnline(results)
}

func (m *Monitor) recordOffline(err error) Snapshot {
	now := m.clock.Now()
	var toEmit []events.Event

	m.mu.Lock()
	wasOnline := m.hasInitialized && m.snapshot.State == StateOnline
	if !m.hasInitialized || wasOnline {
		m.offlineSince = now
	}
	if wasOnline {
		toEmit = append(
			toEmit,
			events.Event{
				ID:        0,
				Timestamp: now,
				Type:      events.TypeRouterOffline,
				Target:    "router",
				Message: fmt.Sprintf(
					"router Clash API unreachable (%s): %v",
					m.client.BaseURL(),
					err,
				),
				Duration: 0,
			},
		)
	}

	m.outbounds = map[string]*outboundState{}
	m.snapshot = Snapshot{
		State:     StateOffline,
		ClashURL:  m.client.BaseURL(),
		Outbounds: []Outbound{},
		LastError: err.Error(),
		UpdatedAt: now,
	}
	m.hasInitialized = true
	snap := cloneSnapshot(m.snapshot)
	m.mu.Unlock()

	m.emitEvents(toEmit)

	return snap
}

func (m *Monitor) recordOnline(results []delayCheckResult) Snapshot {
	now := m.clock.Now()
	var toEmit []events.Event

	m.mu.Lock()
	if m.hasInitialized && m.snapshot.State == StateOffline {
		var outage time.Duration
		if !m.offlineSince.IsZero() {
			outage = now.Sub(m.offlineSince)
		}
		m.offlineSince = time.Time{}
		toEmit = append(
			toEmit,
			events.Event{
				ID:        0,
				Timestamp: now,
				Type:      events.TypeRouterOnline,
				Target:    "router",
				Message: fmt.Sprintf(
					"router Clash API reachable (%s)",
					m.client.BaseURL(),
				),
				Duration: outage,
			},
		)
	}

	nextStates := make(
		map[string]*outboundState,
		len(results),
	)
	outbounds := make(
		[]Outbound,
		0,
		len(results),
	)

	for _, res := range results {
		prev, exists := m.outbounds[res.proxy.Name]
		nextState, ev := evaluateOutbound(
			prev,
			exists,
			res,
			m.cfg.SlowThreshold,
			now,
		)
		nextStates[res.proxy.Name] = nextState
		outbounds = append(
			outbounds,
			nextState.outbound,
		)
		if ev != nil {
			toEmit = append(
				toEmit,
				*ev,
			)
		}
	}

	m.outbounds = nextStates
	m.snapshot = Snapshot{
		State:     StateOnline,
		ClashURL:  m.client.BaseURL(),
		Outbounds: outbounds,
		LastError: "",
		UpdatedAt: now,
	}
	m.hasInitialized = true
	snap := cloneSnapshot(m.snapshot)
	m.mu.Unlock()

	m.emitEvents(toEmit)

	return snap
}

func evaluateOutbound(
	prev *outboundState,
	exists bool,
	res delayCheckResult,
	slowThreshold time.Duration,
	now time.Time,
) (*outboundState, *events.Event) {
	if res.err == nil {
		status := OutboundOK
		if time.Duration(res.delayMs)*time.Millisecond > slowThreshold {
			status = OutboundSLOW
		}

		var prevFailure *time.Time
		if exists && prev.outbound.LastFailure != nil {
			copied := *prev.outbound.LastFailure
			prevFailure = &copied
		}

		next := &outboundState{
			outbound: Outbound{
				Name:                res.proxy.Name,
				Type:                res.proxy.Type,
				Status:              status,
				LatencyMs:           res.delayMs,
				ConsecutiveFailures: 0,
				LastError:           "",
				LastFailure:         prevFailure,
				LastChecked:         now,
			},
			deadSince: time.Time{},
		}

		if exists && prev.outbound.Status == OutboundDEAD {
			var outage time.Duration
			if !prev.deadSince.IsZero() {
				outage = now.Sub(prev.deadSince)
			}
			ev := events.Event{
				ID:        0,
				Timestamp: now,
				Type:      events.TypeOutboundRecovered,
				Target:    res.proxy.Name,
				Message: fmt.Sprintf(
					"outbound %s recovered (%dms)",
					res.proxy.Name,
					res.delayMs,
				),
				Duration: outage,
			}
			return next, &ev
		}

		return next, nil
	}

	// Failure path with anti-flapping (2 consecutive failures -> DEAD).
	failures := 1
	prevStatus := OutboundOK
	prevLatency := 0
	wasDead := false
	deadSince := time.Time{}
	if exists {
		failures = prev.outbound.ConsecutiveFailures + 1
		if prev.outbound.Status != "" {
			prevStatus = prev.outbound.Status
		}
		prevLatency = prev.outbound.LatencyMs
		wasDead = prev.outbound.Status == OutboundDEAD
		deadSince = prev.deadSince
	}

	failTime := now
	status := prevStatus
	latency := prevLatency
	var ev *events.Event

	if failures >= consecutiveFailuresDead {
		status = OutboundDEAD
		latency = 0
		if !wasDead {
			deadSince = now
			downEvent := events.Event{
				ID:        0,
				Timestamp: now,
				Type:      events.TypeOutboundDown,
				Target:    res.proxy.Name,
				Message: fmt.Sprintf(
					"outbound %s is DEAD after %d consecutive failures: %v",
					res.proxy.Name,
					failures,
					res.err,
				),
				Duration: 0,
			}
			ev = &downEvent
		}
	}

	next := &outboundState{
		outbound: Outbound{
			Name:                res.proxy.Name,
			Type:                res.proxy.Type,
			Status:              status,
			LatencyMs:           latency,
			ConsecutiveFailures: failures,
			LastError:           res.err.Error(),
			LastFailure:         &failTime,
			LastChecked:         now,
		},
		deadSince: deadSince,
	}

	return next, ev
}

func (m *Monitor) emitEvents(evs []events.Event) {
	if m.store == nil {
		return
	}
	for _, ev := range evs {
		m.store.Append(ev)
	}
}

func filterMonitoredProxies(proxies map[string]Proxy) []Proxy {
	out := make(
		[]Proxy,
		0,
		len(proxies),
	)
	for _, p := range proxies {
		if shouldSkipProxy(p) {
			continue
		}
		out = append(
			out,
			p,
		)
	}

	slices.SortFunc(
		out,
		func(
			a Proxy,
			b Proxy,
		) int {
			return cmp.Compare(
				a.Name,
				b.Name,
			)
		},
	)

	return out
}

func shouldSkipProxy(p Proxy) bool {
	switch strings.ToLower(p.Type) {
	case "direct", "reject":
		return true
	}

	switch strings.ToLower(p.Name) {
	case "direct", "block", "reject":
		return true
	}

	return false
}

func cloneSnapshot(s Snapshot) Snapshot {
	outbounds := make(
		[]Outbound,
		len(s.Outbounds),
	)
	for i, ob := range s.Outbounds {
		var lastFailure *time.Time
		if ob.LastFailure != nil {
			copied := *ob.LastFailure
			lastFailure = &copied
		}
		ob.LastFailure = lastFailure
		outbounds[i] = ob
	}

	return Snapshot{
		State:     s.State,
		ClashURL:  s.ClashURL,
		Outbounds: outbounds,
		LastError: s.LastError,
		UpdatedAt: s.UpdatedAt,
	}
}
