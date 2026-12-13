package daemon_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/godovdm/vpn-monitor/internal/api"
	"github.com/godovdm/vpn-monitor/internal/clock"
	"github.com/godovdm/vpn-monitor/internal/config"
	"github.com/godovdm/vpn-monitor/internal/daemon"
	"github.com/godovdm/vpn-monitor/internal/events"
	"github.com/godovdm/vpn-monitor/internal/host"
)

func newEventsTestDaemon(
	t *testing.T,
) (*daemon.Daemon, *clock.FakeClock, *events.RingStore, *httptest.Server) {
	t.Helper()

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
	store := events.NewRingStore(
		50,
		events.WithClock(clk),
	)
	probe := &stubHostProbe{
		interfaces: []host.Interface{
			{
				Name:       "en0",
				IPv4:       []string{"192.168.1.42"},
				IPv6:       nil,
				IsUp:       true,
				IsLoopback: false,
			},
		},
		defaultRoute: host.Route{
			Interface: "en0",
			Gateway:   "192.168.1.1",
		},
		dnsServers: []string{"192.168.2.1"},
		processes:  nil,
	}

	d := daemon.New(
		config.Default(),
		probe,
		store,
		clk,
	)

	srv := httptest.NewServer(d.Handler())
	t.Cleanup(srv.Close)

	return d, clk, store, srv
}

func TestDaemonEventsHTTPAPI(t *testing.T) {
	t.Parallel()

	_, clk, store, srv := newEventsTestDaemon(t)
	client := api.NewClient(
		srv.URL,
		srv.Client(),
	)

	// Empty store returns empty slice.
	empty, err := client.Events(context.Background(), 0)
	if err != nil {
		t.Fatalf(
			"Events(0) on empty store error: %v",
			err,
		)
	}
	if len(empty) != 0 {
		t.Fatalf(
			"Events(0) len = %d, want 0",
			len(empty),
		)
	}

	store.Append(events.Event{
		ID:        0,
		Timestamp: time.Time{},
		Type:      events.TypeRouterOffline,
		Target:    "router",
		Message:   "router offline",
		Duration:  0,
	})
	clk.Advance(10 * time.Second)
	store.Append(events.Event{
		ID:        0,
		Timestamp: time.Time{},
		Type:      events.TypeOutboundDown,
		Target:    "MAIN-out",
		Message:   "MAIN-out is DEAD",
		Duration:  0,
	})
	clk.Advance(2*time.Minute + 15*time.Second)
	store.Append(events.Event{
		ID:        0,
		Timestamp: time.Time{},
		Type:      events.TypeOutboundRecovered,
		Target:    "MAIN-out",
		Message:   "MAIN-out recovered",
		Duration:  0,
	})
	clk.Advance(5 * time.Second)
	store.Append(events.Event{
		ID:        0,
		Timestamp: time.Time{},
		Type:      events.TypeRouterOnline,
		Target:    "router",
		Message:   "router online",
		Duration:  0,
	})

	all, err := client.Events(context.Background(), 0)
	if err != nil {
		t.Fatalf(
			"Events(0) error: %v",
			err,
		)
	}
	if len(all) != 4 {
		t.Fatalf(
			"Events(0) len = %d, want 4",
			len(all),
		)
	}
	wantOutboundDur := 2*time.Minute + 15*time.Second
	if all[2].Duration != wantOutboundDur {
		t.Errorf(
			"all[2].Duration = %v, want %v",
			all[2].Duration,
			wantOutboundDur,
		)
	}
	wantRouterDur := 2*time.Minute + 30*time.Second
	if all[3].Duration != wantRouterDur {
		t.Errorf(
			"all[3].Duration = %v, want %v",
			all[3].Duration,
			wantRouterDur,
		)
	}

	limited, err := client.Events(context.Background(), 2)
	if err != nil {
		t.Fatalf(
			"Events(2) error: %v",
			err,
		)
	}
	if len(limited) != 2 {
		t.Fatalf(
			"Events(2) len = %d, want 2",
			len(limited),
		)
	}
	if limited[0].Type != events.TypeOutboundRecovered || limited[1].Type != events.TypeRouterOnline {
		t.Errorf(
			"Events(2) types = [%q, %q], want [outbound.recovered, router.online]",
			limited[0].Type,
			limited[1].Type,
		)
	}

	// Invalid limit parameter must return 400 Bad Request.
	for _, query := range []string{"limit=abc", "limit=-1"} {
		resp, reqErr := srv.Client().Get(srv.URL + "/api/v1/events?" + query)
		if reqErr != nil {
			t.Fatalf(
				"GET /api/v1/events?%s error: %v",
				query,
				reqErr,
			)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf(
				"GET /api/v1/events?%s status = %d, want 400",
				query,
				resp.StatusCode,
			)
		}
	}
}

func TestDaemonEventsStreamSSEMultipleSubscribersAndCleanup(t *testing.T) {
	t.Parallel()

	_, clk, store, srv := newEventsTestDaemon(t)
	client := api.NewClient(
		srv.URL,
		srv.Client(),
	)

	// Verify SSE Content-Type header directly.
	hdrCtx, hdrCancel := context.WithCancel(context.Background())
	req, err := http.NewRequestWithContext(
		hdrCtx,
		http.MethodGet,
		srv.URL+"/api/v1/events/stream",
		nil,
	)
	if err != nil {
		t.Fatalf(
			"NewRequestWithContext error: %v",
			err,
		)
	}
	hdrResp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatalf(
			"GET /api/v1/events/stream error: %v",
			err,
		)
	}
	ct := hdrResp.Header.Get("Content-Type")
	if !strings.HasPrefix(
		ct,
		"text/event-stream",
	) {
		t.Errorf(
			"Content-Type = %q, want text/event-stream",
			ct,
		)
	}
	hdrCancel()
	_ = hdrResp.Body.Close()

	// Start two concurrent SSE subscribers.
	ctx1, cancel1 := context.WithCancel(context.Background())
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()

	ch1 := make(
		chan events.Event,
		4,
	)
	ch2 := make(
		chan events.Event,
		4,
	)
	err1 := make(
		chan error,
		1,
	)
	err2 := make(
		chan error,
		1,
	)

	go func() {
		err1 <- client.StreamEvents(ctx1, func(ev events.Event) error {
			ch1 <- ev
			return nil
		})
	}()
	go func() {
		err2 <- client.StreamEvents(ctx2, func(ev events.Event) error {
			ch2 <- ev
			return nil
		})
	}()

	// Give both HTTP SSE subscriptions a brief moment to connect.
	time.Sleep(50 * time.Millisecond)

	store.Append(events.Event{
		ID:        0,
		Timestamp: time.Time{},
		Type:      events.TypeCanaryDown,
		Target:    "google.com",
		Message:   "google.com unreachable",
		Duration:  0,
	})

	for idx, ch := range []chan events.Event{ch1, ch2} {
		select {
		case got := <-ch:
			if got.Type != events.TypeCanaryDown || got.Target != "google.com" {
				t.Fatalf(
					"sub%d got %+v, want canary.down/google.com",
					idx+1,
					got,
				)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf(
				"timed out waiting for sub%d first SSE event",
				idx+1,
			)
		}
	}

	// Disconnect subscriber 1 cleanly.
	cancel1()
	select {
	case gotErr := <-err1:
		if !errors.Is(gotErr, context.Canceled) {
			t.Fatalf(
				"sub1 exit err = %v, want context.Canceled",
				gotErr,
			)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for sub1 to exit after cancel")
	}

	// Subscriber 2 must continue receiving events, including outage duration.
	clk.Advance(40 * time.Second)
	store.Append(events.Event{
		ID:        0,
		Timestamp: time.Time{},
		Type:      events.TypeCanaryRecovered,
		Target:    "google.com",
		Message:   "google.com recovered",
		Duration:  0,
	})

	select {
	case got := <-ch2:
		if got.Type != events.TypeCanaryRecovered || got.Duration != 40*time.Second {
			t.Fatalf(
				"sub2 got %+v, want canary.recovered with duration 40s",
				got,
			)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for sub2 recovery SSE event")
	}

	cancel2()
	select {
	case gotErr := <-err2:
		if !errors.Is(gotErr, context.Canceled) {
			t.Fatalf(
				"sub2 exit err = %v, want context.Canceled",
				gotErr,
			)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for sub2 to exit after cancel")
	}
}
