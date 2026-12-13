package canary_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/godovdm/vpn-monitor/internal/canary"
	"github.com/godovdm/vpn-monitor/internal/clock"
	"github.com/godovdm/vpn-monitor/internal/config"
	"github.com/godovdm/vpn-monitor/internal/events"
	"github.com/godovdm/vpn-monitor/internal/host"
)

type fakeHostProbe struct {
	routesByHost map[string]host.Route
	defaultRoute host.Route
}

func (f *fakeHostProbe) Interfaces(_ context.Context) ([]host.Interface, error) {
	return nil, nil
}

func (f *fakeHostProbe) DefaultRoute(_ context.Context) (host.Route, error) {
	return f.defaultRoute, nil
}

func (f *fakeHostProbe) DNSServers(_ context.Context) ([]string, error) {
	return nil, nil
}

func (f *fakeHostProbe) ProcessNames(_ context.Context) ([]string, error) {
	return nil, nil
}

func (f *fakeHostProbe) RouteForHost(
	_ context.Context,
	targetHost string,
) (host.Route, error) {
	if r, ok := f.routesByHost[targetHost]; ok {
		return r, nil
	}
	return f.defaultRoute, nil
}

func TestMonitorClassifiesOKSlowFailAndHeadFallback(t *testing.T) {
	t.Parallel()

	okServer := httptest.NewServer(http.HandlerFunc(func(
		w http.ResponseWriter,
		r *http.Request,
	) {
		if r.Method != http.MethodHead {
			t.Errorf(
				"okServer received %s, want HEAD",
				r.Method,
			)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer okServer.Close()

	var getFallbackCalled atomic.Bool
	fallbackServer := httptest.NewServer(http.HandlerFunc(func(
		w http.ResponseWriter,
		r *http.Request,
	) {
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if r.Method == http.MethodGet {
			getFallbackCalled.Store(true)
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer fallbackServer.Close()

	slowServer := httptest.NewServer(http.HandlerFunc(func(
		w http.ResponseWriter,
		_ *http.Request,
	) {
		time.Sleep(40 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer slowServer.Close()

	httpFailServer := httptest.NewServer(http.HandlerFunc(func(
		w http.ResponseWriter,
		_ *http.Request,
	) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer httpFailServer.Close()

	deadServer := httptest.NewServer(http.HandlerFunc(func(
		w http.ResponseWriter,
		_ *http.Request,
	) {
		w.WriteHeader(http.StatusOK)
	}))
	deadURL := deadServer.URL
	deadServer.Close()

	now := time.Date(
		2026,
		time.March,
		15,
		16,
		0,
		0,
		0,
		time.UTC,
	)
	clk := clock.NewFake(now)
	store := events.NewRingStore(50)
	probe := &fakeHostProbe{
		routesByHost: nil,
		defaultRoute: host.Route{
			Interface: "en0",
			Gateway:   "192.168.1.1",
		},
	}

	targets := []config.CanaryConfig{
		{
			Name:          "ok-site",
			URL:           okServer.URL,
			ExpectedVia:   "",
			SlowThreshold: 500 * time.Millisecond,
		},
		{
			Name:          "head-405-site",
			URL:           fallbackServer.URL,
			ExpectedVia:   "",
			SlowThreshold: 500 * time.Millisecond,
		},
		{
			Name:          "slow-site",
			URL:           slowServer.URL,
			ExpectedVia:   "",
			SlowThreshold: 15 * time.Millisecond,
		},
		{
			Name:          "http-503-site",
			URL:           httpFailServer.URL,
			ExpectedVia:   "",
			SlowThreshold: 500 * time.Millisecond,
		},
		{
			Name:          "tcp-dead-site",
			URL:           deadURL,
			ExpectedVia:   "",
			SlowThreshold: 500 * time.Millisecond,
		},
	}

	mon := canary.NewMonitor(
		targets,
		probe,
		func() []host.LocalVPN {
			return nil
		},
		store,
		clk,
	)

	results := mon.Poll(context.Background())
	if len(results) != 5 {
		t.Fatalf(
			"len(results) = %d, want 5",
			len(results),
		)
	}

	if results[0].Status != canary.StatusOK || results[0].HTTPStatus != http.StatusOK {
		t.Errorf(
			"ok-site = %+v, want StatusOK and HTTP 200",
			results[0],
		)
	}
	if results[0].Interface != "en0" || results[0].Via != "direct" {
		t.Errorf(
			"ok-site route = (%q, %q), want (en0, direct)",
			results[0].Interface,
			results[0].Via,
		)
	}
	if !results[0].CheckedAt.Equal(now) {
		t.Errorf(
			"ok-site CheckedAt = %v, want %v",
			results[0].CheckedAt,
			now,
		)
	}

	if results[1].Status != canary.StatusOK || !getFallbackCalled.Load() {
		t.Errorf(
			"head-405-site = %+v (getFallbackCalled=%v), want StatusOK via GET fallback",
			results[1],
			getFallbackCalled.Load(),
		)
	}

	if results[2].Status != canary.StatusSlow {
		t.Errorf(
			"slow-site.Status = %q, want %q (latency=%v)",
			results[2].Status,
			canary.StatusSlow,
			results[2].Latency,
		)
	}

	if results[3].Status != canary.StatusFail || results[3].HTTPStatus != http.StatusServiceUnavailable || results[3].FailureStage != canary.StageHTTP {
		t.Errorf(
			"http-503-site = %+v, want FAIL, HTTP 503, stage=http",
			results[3],
		)
	}

	if results[4].Status != canary.StatusFail || results[4].FailureStage != canary.StageTCP {
		t.Errorf(
			"tcp-dead-site = %+v, want FAIL, stage=tcp",
			results[4],
		)
	}
}

func TestMonitorExpectedViaRouteLeakDetection(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(
		w http.ResponseWriter,
		_ *http.Request,
	) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	now := time.Date(
		2026,
		time.March,
		15,
		16,
		5,
		0,
		0,
		time.UTC,
	)
	clk := clock.NewFake(now)
	store := events.NewRingStore(50)

	vpns := []host.LocalVPN{
		{
			Name:      "NetBird",
			Kind:      host.VPNKindNetBird,
			Interface: "utun3",
			IPv4:      "100.64.1.2",
		},
		{
			Name:      "Amnezia",
			Kind:      host.VPNKindAmnezia,
			Interface: "utun4",
			IPv4:      "10.8.0.2",
		},
	}

	cases := []struct {
		name        string
		expectedVia string
		routeIface  string
		wantStatus  canary.Status
		wantVia     string
	}{
		{
			name:        "netbird matches utun3",
			expectedVia: "netbird",
			routeIface:  "utun3",
			wantStatus:  canary.StatusOK,
			wantVia:     "netbird",
		},
		{
			name:        "netbird leaks via en0",
			expectedVia: "netbird",
			routeIface:  "en0",
			wantStatus:  canary.StatusWrongRoute,
			wantVia:     "direct",
		},
		{
			name:        "direct captured by netbird",
			expectedVia: "direct",
			routeIface:  "utun3",
			wantStatus:  canary.StatusWrongRoute,
			wantVia:     "netbird",
		},
		{
			name:        "router matches physical en0",
			expectedVia: "router",
			routeIface:  "en0",
			wantStatus:  canary.StatusOK,
			wantVia:     "direct",
		},
		{
			name:        "amnezia matches utun4",
			expectedVia: "amnezia",
			routeIface:  "utun4",
			wantStatus:  canary.StatusOK,
			wantVia:     "amnezia",
		},
		{
			name:        "amnezia mismatches netbird",
			expectedVia: "amnezia",
			routeIface:  "utun3",
			wantStatus:  canary.StatusWrongRoute,
			wantVia:     "netbird",
		},
	}

	for _, tc := range cases {
		t.Run(
			tc.name,
			func(t *testing.T) {
				t.Parallel()

				probe := &fakeHostProbe{
					routesByHost: nil,
					defaultRoute: host.Route{
						Interface: tc.routeIface,
						Gateway:   "",
					},
				}
				targets := []config.CanaryConfig{
					{
						Name:          tc.name,
						URL:           srv.URL,
						ExpectedVia:   tc.expectedVia,
						SlowThreshold: 500 * time.Millisecond,
					},
				}

				mon := canary.NewMonitor(
					targets,
					probe,
					func() []host.LocalVPN {
						return vpns
					},
					store,
					clk,
				)

				results := mon.Poll(context.Background())
				if len(results) != 1 {
					t.Fatalf(
						"len(results) = %d, want 1",
						len(results),
					)
				}
				if results[0].Status != tc.wantStatus {
					t.Errorf(
						"Status = %q, want %q (res=%+v)",
						results[0].Status,
						tc.wantStatus,
						results[0],
					)
				}
				if results[0].Via != tc.wantVia {
					t.Errorf(
						"Via = %q, want %q",
						results[0].Via,
						tc.wantVia,
					)
				}
			},
		)
	}
}

func TestMonitorEmitsTransitionEventsWithOutageDuration(t *testing.T) {
	t.Parallel()

	var httpCode atomic.Int32
	httpCode.Store(http.StatusOK)

	srv := httptest.NewServer(http.HandlerFunc(func(
		w http.ResponseWriter,
		_ *http.Request,
	) {
		w.WriteHeader(int(httpCode.Load()))
	}))
	defer srv.Close()

	t0 := time.Date(
		2026,
		time.March,
		15,
		17,
		0,
		0,
		0,
		time.UTC,
	)
	clk := clock.NewFake(t0)
	store := events.NewRingStore(50)
	probe := &fakeHostProbe{
		routesByHost: nil,
		defaultRoute: host.Route{
			Interface: "utun3",
			Gateway:   "",
		},
	}
	vpns := []host.LocalVPN{
		{
			Name:      "NetBird",
			Kind:      host.VPNKindNetBird,
			Interface: "utun3",
			IPv4:      "100.64.1.2",
		},
	}

	mon := canary.NewMonitor(
		[]config.CanaryConfig{
			{
				Name:          "corp",
				URL:           srv.URL,
				ExpectedVia:   "netbird",
				SlowThreshold: 500 * time.Millisecond,
			},
		},
		probe,
		func() []host.LocalVPN {
			return vpns
		},
		store,
		clk,
	)

	// Poll 1: baseline OK -> no events.
	mon.Poll(context.Background())
	if got := store.List(0); len(got) != 0 {
		t.Fatalf(
			"baseline poll emitted %d events, want 0: %+v",
			len(got),
			got,
		)
	}

	// Poll 2 (+1m): goes FAIL -> canary.down.
	clk.Advance(1 * time.Minute)
	httpCode.Store(http.StatusServiceUnavailable)
	mon.Poll(context.Background())

	// Poll 3 (+2m): stays FAIL -> no duplicate event.
	clk.Advance(1 * time.Minute)
	mon.Poll(context.Background())

	// Poll 4 (+4m): recovers to OK -> canary.recovered with 3m duration.
	clk.Advance(2 * time.Minute)
	httpCode.Store(http.StatusOK)
	mon.Poll(context.Background())

	// Poll 5 (+5m): route leaks to en0 -> canary.wrong_route.
	clk.Advance(1 * time.Minute)
	probe.defaultRoute = host.Route{
		Interface: "en0",
		Gateway:   "192.168.1.1",
	}
	mon.Poll(context.Background())

	// Poll 6 (+6m): stays WRONG_ROUTE -> no duplicate event.
	clk.Advance(1 * time.Minute)
	mon.Poll(context.Background())

	// Poll 7 (+7m): route restored to utun3 -> canary.recovered with 2m duration.
	clk.Advance(1 * time.Minute)
	probe.defaultRoute = host.Route{
		Interface: "utun3",
		Gateway:   "",
	}
	mon.Poll(context.Background())

	evs := store.List(0)
	if len(evs) != 4 {
		t.Fatalf(
			"got %d events, want 4: %+v",
			len(evs),
			evs,
		)
	}

	if evs[0].Type != events.TypeCanaryDown || evs[0].Target != "corp" {
		t.Errorf(
			"evs[0] = %+v, want canary.down for corp",
			evs[0],
		)
	}
	if evs[1].Type != events.TypeCanaryRecovered || evs[1].Target != "corp" || evs[1].Duration != 3*time.Minute {
		t.Errorf(
			"evs[1] = %+v, want canary.recovered for corp with 3m duration",
			evs[1],
		)
	}
	if evs[2].Type != events.TypeCanaryWrongRoute || evs[2].Target != "corp" {
		t.Errorf(
			"evs[2] = %+v, want canary.wrong_route for corp",
			evs[2],
		)
	}
	if evs[3].Type != events.TypeCanaryRecovered || evs[3].Target != "corp" || evs[3].Duration != 2*time.Minute {
		t.Errorf(
			"evs[3] = %+v, want canary.recovered for corp with 2m duration",
			evs[3],
		)
	}
}

func TestMonitorExpectedViaRouterVsDirectVsNetbird(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(
		w http.ResponseWriter,
		_ *http.Request,
	) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	now := time.Date(
		2026,
		time.March,
		15,
		17,
		0,
		0,
		0,
		time.UTC,
	)
	clk := clock.NewFake(now)
	store := events.NewRingStore(50)

	vpns := []host.LocalVPN{
		{
			Name:      "NetBird",
			Kind:      host.VPNKindNetBird,
			Interface: "utun3",
			IPv4:      "100.64.1.2",
		},
	}

	cases := []struct {
		name         string
		expectedVia  string
		routeIface   string
		routerOnline bool
		wantStatus   canary.Status
		wantVia      string
	}{
		{
			name:         "router expected matches en0 when router online",
			expectedVia:  "router",
			routeIface:   "en0",
			routerOnline: true,
			wantStatus:   canary.StatusOK,
			wantVia:      "router",
		},
		{
			name:         "router expected fails as wrong route when router offline",
			expectedVia:  "router",
			routeIface:   "en0",
			routerOnline: false,
			wantStatus:   canary.StatusWrongRoute,
			wantVia:      "direct",
		},
		{
			name:         "router expected fails as wrong route when captured by netbird",
			expectedVia:  "router",
			routeIface:   "utun3",
			routerOnline: true,
			wantStatus:   canary.StatusWrongRoute,
			wantVia:      "netbird",
		},
		{
			name:         "direct expected matches en0 when router offline",
			expectedVia:  "direct",
			routeIface:   "en0",
			routerOnline: false,
			wantStatus:   canary.StatusOK,
			wantVia:      "direct",
		},
		{
			name:         "direct expected matches en0 when router online",
			expectedVia:  "direct",
			routeIface:   "en0",
			routerOnline: true,
			wantStatus:   canary.StatusOK,
			wantVia:      "router",
		},
		{
			name:         "direct expected fails as wrong route when captured by netbird",
			expectedVia:  "direct",
			routeIface:   "utun3",
			routerOnline: true,
			wantStatus:   canary.StatusWrongRoute,
			wantVia:      "netbird",
		},
		{
			name:         "netbird expected matches utun3",
			expectedVia:  "netbird",
			routeIface:   "utun3",
			routerOnline: true,
			wantStatus:   canary.StatusOK,
			wantVia:      "netbird",
		},
		{
			name:         "netbird expected fails as wrong route when leaving via en0",
			expectedVia:  "netbird",
			routeIface:   "en0",
			routerOnline: true,
			wantStatus:   canary.StatusWrongRoute,
			wantVia:      "router",
		},
	}

	for _, tc := range cases {
		t.Run(
			tc.name,
			func(t *testing.T) {
				t.Parallel()

				probe := &fakeHostProbe{
					routesByHost: nil,
					defaultRoute: host.Route{
						Interface: tc.routeIface,
						Gateway:   "",
					},
				}
				targets := []config.CanaryConfig{
					{
						Name:          tc.name,
						URL:           srv.URL,
						ExpectedVia:   tc.expectedVia,
						SlowThreshold: 500 * time.Millisecond,
					},
				}

				mon := canary.NewMonitor(
					targets,
					probe,
					func() []host.LocalVPN {
						return vpns
					},
					store,
					clk,
					canary.WithRouterOnline(func() bool {
						return tc.routerOnline
					}),
				)

				results := mon.Poll(context.Background())
				if len(results) != 1 {
					t.Fatalf(
						"len(results) = %d, want 1",
						len(results),
					)
				}
				if results[0].Status != tc.wantStatus {
					t.Errorf(
						"Status = %q, want %q (res=%+v)",
						results[0].Status,
						tc.wantStatus,
						results[0],
					)
				}
				if results[0].Via != tc.wantVia {
					t.Errorf(
						"Via = %q, want %q",
						results[0].Via,
						tc.wantVia,
					)
				}
			},
		)
	}
}
