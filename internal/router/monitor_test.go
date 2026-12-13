package router_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/godovdm/vpn-monitor/internal/clock"
	"github.com/godovdm/vpn-monitor/internal/events"
	"github.com/godovdm/vpn-monitor/internal/router"
)

type fakeClashServer struct {
	mu          sync.Mutex
	offline     bool
	proxies     map[string]router.Proxy
	delays      map[string]int
	failProxies map[string]bool
	delayCalls  []string
}

func newFakeClashServer(t *testing.T) (*fakeClashServer, *httptest.Server) {
	t.Helper()

	state := &fakeClashServer{
		mu:          sync.Mutex{},
		offline:     false,
		proxies:     map[string]router.Proxy{},
		delays:      map[string]int{},
		failProxies: map[string]bool{},
		delayCalls:  nil,
	}

	srv := httptest.NewServer(http.HandlerFunc(func(
		w http.ResponseWriter,
		r *http.Request,
	) {
		state.mu.Lock()
		defer state.mu.Unlock()

		if state.offline {
			w.WriteHeader(http.StatusBadGateway)
			return
		}

		w.Header().Set(
			"Content-Type",
			"application/json",
		)

		if r.URL.Path == "/proxies" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"proxies": state.proxies,
			})
			return
		}

		for name := range state.proxies {
			if r.URL.Path == "/proxies/"+name+"/delay" {
				state.delayCalls = append(
					state.delayCalls,
					name,
				)
				if state.failProxies[name] {
					w.WriteHeader(http.StatusGatewayTimeout)
					_ = json.NewEncoder(w).Encode(map[string]any{
						"message": "timeout",
					})
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"delay": state.delays[name],
				})
				return
			}
		}

		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(srv.Close)

	return state, srv
}

func TestMonitorSkipsDirectRejectAndClassifiesOKAndSLOW(t *testing.T) {
	t.Parallel()

	fake, srv := newFakeClashServer(t)
	fake.proxies = map[string]router.Proxy{
		"MAIN-out": {
			Name:  "MAIN-out",
			Type:  "VLESS",
			Now:   "",
			All:   nil,
			Alive: true,
		},
		"RUSSIA-out": {
			Name:  "RUSSIA-out",
			Type:  "Selector",
			Now:   "ru-1",
			All:   []string{"ru-1"},
			Alive: true,
		},
		"direct": {
			Name:  "direct",
			Type:  "Direct",
			Now:   "",
			All:   nil,
			Alive: true,
		},
		"block": {
			Name:  "block",
			Type:  "Reject",
			Now:   "",
			All:   nil,
			Alive: true,
		},
	}
	fake.delays["MAIN-out"] = 120
	fake.delays["RUSSIA-out"] = 650

	start := time.Date(
		2026,
		time.March,
		15,
		12,
		0,
		0,
		0,
		time.UTC,
	)
	clk := clock.NewFake(start)
	store := events.NewRingStore(50)
	client := router.NewClient(
		srv.URL,
		"",
		srv.Client(),
	)
	monitor := router.NewMonitor(
		client,
		router.MonitorConfig{
			DelayTestURL:  "http://www.gstatic.com/generate_204",
			DelayTimeout:  5 * time.Second,
			SlowThreshold: 500 * time.Millisecond,
		},
		store,
		clk,
	)

	snap := monitor.Poll(context.Background())
	if snap.State != router.StateOnline {
		t.Fatalf(
			"snap.State = %q, want ONLINE",
			snap.State,
		)
	}
	if len(snap.Outbounds) != 2 {
		t.Fatalf(
			"len(snap.Outbounds) = %d, want 2 (excluding direct/block): %+v",
			len(snap.Outbounds),
			snap.Outbounds,
		)
	}

	// Sorted alphabetically: MAIN-out, RUSSIA-out.
	if snap.Outbounds[0].Name != "MAIN-out" || snap.Outbounds[0].Status != router.OutboundOK || snap.Outbounds[0].LatencyMs != 120 {
		t.Errorf(
			"Outbounds[0] = %+v, want MAIN-out OK 120ms",
			snap.Outbounds[0],
		)
	}
	if snap.Outbounds[1].Name != "RUSSIA-out" || snap.Outbounds[1].Status != router.OutboundSLOW || snap.Outbounds[1].LatencyMs != 650 {
		t.Errorf(
			"Outbounds[1] = %+v, want RUSSIA-out SLOW 650ms",
			snap.Outbounds[1],
		)
	}

	fake.mu.Lock()
	delayCalls := append(
		[]string{},
		fake.delayCalls...,
	)
	fake.mu.Unlock()
	if len(delayCalls) != 2 {
		t.Errorf(
			"delayCalls = %v, want only MAIN-out and RUSSIA-out",
			delayCalls,
		)
	}
	if len(store.List(0)) != 0 {
		t.Errorf(
			"expected 0 events on initial healthy poll, got %+v",
			store.List(0),
		)
	}
}

func TestMonitorAntiFlappingAndOutageDuration(t *testing.T) {
	t.Parallel()

	fake, srv := newFakeClashServer(t)
	fake.proxies = map[string]router.Proxy{
		"MAIN-out": {
			Name:  "MAIN-out",
			Type:  "VLESS",
			Now:   "",
			All:   nil,
			Alive: true,
		},
	}
	fake.delays["MAIN-out"] = 90

	start := time.Date(
		2026,
		time.March,
		15,
		12,
		0,
		0,
		0,
		time.UTC,
	)
	clk := clock.NewFake(start)
	store := events.NewRingStore(50)
	client := router.NewClient(
		srv.URL,
		"",
		srv.Client(),
	)
	monitor := router.NewMonitor(
		client,
		router.MonitorConfig{
			DelayTestURL:  "http://www.gstatic.com/generate_204",
			DelayTimeout:  5 * time.Second,
			SlowThreshold: 500 * time.Millisecond,
		},
		store,
		clk,
	)

	// Poll 1: healthy OK.
	snap1 := monitor.Poll(context.Background())
	if snap1.Outbounds[0].Status != router.OutboundOK {
		t.Fatalf(
			"Poll 1 status = %q, want OK",
			snap1.Outbounds[0].Status,
		)
	}

	// Poll 2: 1st failure -> anti-flapping keeps it non-DEAD, no outbound.down event.
	clk.Advance(30 * time.Second)
	fake.mu.Lock()
	fake.failProxies["MAIN-out"] = true
	fake.mu.Unlock()

	snap2 := monitor.Poll(context.Background())
	if snap2.Outbounds[0].Status != router.OutboundOK {
		t.Errorf(
			"Poll 2 (1st failure) status = %q, want OK (anti-flapping)",
			snap2.Outbounds[0].Status,
		)
	}
	if snap2.Outbounds[0].ConsecutiveFailures != 1 {
		t.Errorf(
			"Poll 2 ConsecutiveFailures = %d, want 1",
			snap2.Outbounds[0].ConsecutiveFailures,
		)
	}
	if snap2.Outbounds[0].LastFailure == nil || !snap2.Outbounds[0].LastFailure.Equal(start.Add(30*time.Second)) {
		t.Errorf(
			"Poll 2 LastFailure = %v, want %v",
			snap2.Outbounds[0].LastFailure,
			start.Add(30*time.Second),
		)
	}
	if len(store.List(0)) != 0 {
		t.Fatalf(
			"expected 0 events after single failure, got %+v",
			store.List(0),
		)
	}

	// Poll 3: 2nd consecutive failure -> DEAD + outbound.down event.
	clk.Advance(30 * time.Second)
	snap3 := monitor.Poll(context.Background())
	if snap3.Outbounds[0].Status != router.OutboundDEAD {
		t.Fatalf(
			"Poll 3 (2nd failure) status = %q, want DEAD",
			snap3.Outbounds[0].Status,
		)
	}
	evs := store.List(0)
	if len(evs) != 1 || evs[0].Type != events.TypeOutboundDown || evs[0].Target != "MAIN-out" {
		t.Fatalf(
			"events after 2nd failure = %+v, want 1 outbound.down for MAIN-out",
			evs,
		)
	}

	// Poll 4: 3rd consecutive failure -> still DEAD, no duplicate event.
	clk.Advance(30 * time.Second)
	snap4 := monitor.Poll(context.Background())
	if snap4.Outbounds[0].Status != router.OutboundDEAD {
		t.Fatalf(
			"Poll 4 status = %q, want DEAD",
			snap4.Outbounds[0].Status,
		)
	}
	if len(store.List(0)) != 1 {
		t.Fatalf(
			"expected no duplicate outbound.down, got %+v",
			store.List(0),
		)
	}

	// Poll 5: 1 success after 90s of DEAD -> immediate recovery to OK + outbound.recovered with Duration=90s.
	clk.Advance(60 * time.Second)
	fake.mu.Lock()
	fake.failProxies["MAIN-out"] = false
	fake.delays["MAIN-out"] = 110
	fake.mu.Unlock()

	snap5 := monitor.Poll(context.Background())
	if snap5.Outbounds[0].Status != router.OutboundOK || snap5.Outbounds[0].LatencyMs != 110 {
		t.Fatalf(
			"Poll 5 status = %+v, want OK 110ms",
			snap5.Outbounds[0],
		)
	}
	if snap5.Outbounds[0].ConsecutiveFailures != 0 {
		t.Errorf(
			"Poll 5 ConsecutiveFailures = %d, want 0",
			snap5.Outbounds[0].ConsecutiveFailures,
		)
	}

	evs = store.List(0)
	if len(evs) != 2 {
		t.Fatalf(
			"len(events) = %d, want 2: %+v",
			len(evs),
			evs,
		)
	}
	if evs[1].Type != events.TypeOutboundRecovered || evs[1].Target != "MAIN-out" {
		t.Errorf(
			"events[1] = %+v, want outbound.recovered for MAIN-out",
			evs[1],
		)
	}
	if evs[1].Duration != 90*time.Second {
		t.Errorf(
			"outbound.recovered Duration = %v, want 90s",
			evs[1].Duration,
		)
	}
}

func TestMonitorRouterOfflineAndReconnectEvents(t *testing.T) {
	t.Parallel()

	fake, srv := newFakeClashServer(t)
	fake.proxies = map[string]router.Proxy{
		"MAIN-out": {
			Name:  "MAIN-out",
			Type:  "VLESS",
			Now:   "",
			All:   nil,
			Alive: true,
		},
	}
	fake.delays["MAIN-out"] = 75

	start := time.Date(
		2026,
		time.March,
		15,
		13,
		0,
		0,
		0,
		time.UTC,
	)
	clk := clock.NewFake(start)
	store := events.NewRingStore(50)
	client := router.NewClient(
		srv.URL,
		"",
		srv.Client(),
	)
	monitor := router.NewMonitor(
		client,
		router.MonitorConfig{
			DelayTestURL:  "http://www.gstatic.com/generate_204",
			DelayTimeout:  5 * time.Second,
			SlowThreshold: 500 * time.Millisecond,
		},
		store,
		clk,
	)

	// Poll 1: ONLINE.
	snap1 := monitor.Poll(context.Background())
	if snap1.State != router.StateOnline {
		t.Fatalf(
			"Poll 1 state = %q, want ONLINE",
			snap1.State,
		)
	}

	// Poll 2: Router unreachable -> OFFLINE + router.offline event.
	clk.Advance(30 * time.Second)
	fake.mu.Lock()
	fake.offline = true
	fake.mu.Unlock()

	snap2 := monitor.Poll(context.Background())
	if snap2.State != router.StateOffline {
		t.Fatalf(
			"Poll 2 state = %q, want OFFLINE",
			snap2.State,
		)
	}
	if len(snap2.Outbounds) != 0 {
		t.Errorf(
			"expected empty Outbounds when OFFLINE, got %+v",
			snap2.Outbounds,
		)
	}
	evs := store.List(0)
	if len(evs) != 1 || evs[0].Type != events.TypeRouterOffline {
		t.Fatalf(
			"events after offline = %+v, want 1 router.offline",
			evs,
		)
	}

	// Poll 3: still OFFLINE -> no duplicate router.offline.
	clk.Advance(30 * time.Second)
	_ = monitor.Poll(context.Background())
	if len(store.List(0)) != 1 {
		t.Fatalf(
			"expected no duplicate router.offline, got %+v",
			store.List(0),
		)
	}

	// Poll 4: Router reachable again after 2m total offline -> ONLINE + router.online with Duration=2m.
	clk.Advance(90 * time.Second)
	fake.mu.Lock()
	fake.offline = false
	fake.mu.Unlock()

	snap4 := monitor.Poll(context.Background())
	if snap4.State != router.StateOnline {
		t.Fatalf(
			"Poll 4 state = %q, want ONLINE",
			snap4.State,
		)
	}
	if len(snap4.Outbounds) != 1 || snap4.Outbounds[0].Status != router.OutboundOK {
		t.Errorf(
			"Poll 4 outbounds = %+v, want [MAIN-out OK]",
			snap4.Outbounds,
		)
	}
	evs = store.List(0)
	if len(evs) != 2 || evs[1].Type != events.TypeRouterOnline {
		t.Fatalf(
			"events after reconnect = %+v, want router.online as 2nd event",
			evs,
		)
	}
	if evs[1].Duration != 2*time.Minute {
		t.Errorf(
			"router.online Duration = %v, want 2m",
			evs[1].Duration,
		)
	}
}

func TestMonitorTransientSingleFailureEmitsNoEvents(t *testing.T) {
	t.Parallel()

	fake, srv := newFakeClashServer(t)
	fake.proxies = map[string]router.Proxy{
		"MAIN-out": {
			Name:  "MAIN-out",
			Type:  "VLESS",
			Now:   "",
			All:   nil,
			Alive: true,
		},
	}
	fake.delays["MAIN-out"] = 100

	start := time.Date(
		2026,
		time.March,
		15,
		14,
		0,
		0,
		0,
		time.UTC,
	)
	clk := clock.NewFake(start)
	store := events.NewRingStore(50)
	client := router.NewClient(
		srv.URL,
		"",
		srv.Client(),
	)
	monitor := router.NewMonitor(
		client,
		router.MonitorConfig{
			DelayTestURL:  "http://www.gstatic.com/generate_204",
			DelayTimeout:  5 * time.Second,
			SlowThreshold: 500 * time.Millisecond,
		},
		store,
		clk,
	)

	_ = monitor.Poll(context.Background())

	clk.Advance(30 * time.Second)
	fake.mu.Lock()
	fake.failProxies["MAIN-out"] = true
	fake.mu.Unlock()
	snapFail := monitor.Poll(context.Background())
	if snapFail.Outbounds[0].Status != router.OutboundOK {
		t.Fatalf(
			"transient 1st failure status = %q, want OK",
			snapFail.Outbounds[0].Status,
		)
	}

	clk.Advance(30 * time.Second)
	fake.mu.Lock()
	fake.failProxies["MAIN-out"] = false
	fake.delays["MAIN-out"] = 95
	fake.mu.Unlock()
	snapOK := monitor.Poll(context.Background())
	if snapOK.Outbounds[0].Status != router.OutboundOK || snapOK.Outbounds[0].ConsecutiveFailures != 0 {
		t.Fatalf(
			"after recovery from single failure = %+v, want OK with 0 failures",
			snapOK.Outbounds[0],
		)
	}

	if evs := store.List(0); len(evs) != 0 {
		t.Errorf(
			"expected 0 events for transient single failure, got %+v",
			evs,
		)
	}
}

func TestMonitorStartsOfflineAndRecoversWhenRouterReturns(t *testing.T) {
	t.Parallel()

	fake, srv := newFakeClashServer(t)
	fake.offline = true
	fake.proxies = map[string]router.Proxy{
		"MAIN-out": {
			Name:  "MAIN-out",
			Type:  "VLESS",
			Now:   "",
			All:   nil,
			Alive: true,
		},
	}
	fake.delays["MAIN-out"] = 60

	start := time.Date(
		2026,
		time.March,
		15,
		15,
		0,
		0,
		0,
		time.UTC,
	)
	clk := clock.NewFake(start)
	store := events.NewRingStore(50)
	client := router.NewClient(
		srv.URL,
		"",
		srv.Client(),
	)
	monitor := router.NewMonitor(
		client,
		router.MonitorConfig{
			DelayTestURL:  "http://www.gstatic.com/generate_204",
			DelayTimeout:  5 * time.Second,
			SlowThreshold: 500 * time.Millisecond,
		},
		store,
		clk,
	)

	snap1 := monitor.Poll(context.Background())
	if snap1.State != router.StateOffline {
		t.Fatalf(
			"initial state = %q, want OFFLINE",
			snap1.State,
		)
	}
	if len(store.List(0)) != 0 {
		t.Fatalf(
			"expected 0 events on initial offline poll, got %+v",
			store.List(0),
		)
	}

	clk.Advance(45 * time.Second)
	fake.mu.Lock()
	fake.offline = false
	fake.mu.Unlock()

	snap2 := monitor.Poll(context.Background())
	if snap2.State != router.StateOnline {
		t.Fatalf(
			"recovered state = %q, want ONLINE",
			snap2.State,
		)
	}
	evs := store.List(0)
	if len(evs) != 1 || evs[0].Type != events.TypeRouterOnline || evs[0].Duration != 45*time.Second {
		t.Errorf(
			"events = %+v, want 1 router.online with Duration=45s",
			evs,
		)
	}
}
