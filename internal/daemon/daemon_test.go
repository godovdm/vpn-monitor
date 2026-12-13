package daemon_test

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/godovdm/vpn-monitor/internal/api"
	"github.com/godovdm/vpn-monitor/internal/canary"
	"github.com/godovdm/vpn-monitor/internal/clock"
	"github.com/godovdm/vpn-monitor/internal/config"
	"github.com/godovdm/vpn-monitor/internal/daemon"
	"github.com/godovdm/vpn-monitor/internal/events"
	"github.com/godovdm/vpn-monitor/internal/host"
	"github.com/godovdm/vpn-monitor/internal/router"
)

type stubHostProbe struct {
	interfaces   []host.Interface
	defaultRoute host.Route
	dnsServers   []string
	processes    []string
}

func (s *stubHostProbe) Interfaces(_ context.Context) ([]host.Interface, error) {
	return s.interfaces, nil
}

func (s *stubHostProbe) DefaultRoute(_ context.Context) (host.Route, error) {
	return s.defaultRoute, nil
}

func (s *stubHostProbe) DNSServers(_ context.Context) ([]string, error) {
	return s.dnsServers, nil
}

func (s *stubHostProbe) ProcessNames(_ context.Context) ([]string, error) {
	return s.processes, nil
}

func (s *stubHostProbe) RouteForHost(_ context.Context, _ string) (host.Route, error) {
	return s.defaultRoute, nil
}

func TestDaemonStatusAndHealthHTTPAPI(t *testing.T) {
	t.Parallel()

	now := time.Date(
		2026,
		time.March,
		15,
		14,
		30,
		0,
		0,
		time.UTC,
	)
	clk := clock.NewFake(now)
	store := events.NewRingStore(100)
	probe := &stubHostProbe{
		interfaces: []host.Interface{
			{
				Name:       "en0",
				IPv4:       []string{"192.168.1.42"},
				IPv6:       nil,
				IsUp:       true,
				IsLoopback: false,
			},
			{
				Name:       "utun0",
				IPv4:       nil,
				IPv6:       []string{"fe80::1"},
				IsUp:       true,
				IsLoopback: false,
			},
			{
				Name:       "utun3",
				IPv4:       []string{"100.64.5.6"},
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
		processes:  []string{"/usr/local/bin/netbird"},
	}

	cfg := config.Default()
	cfg.Router.ClashURL = ""

	d := daemon.New(
		cfg,
		probe,
		store,
		clk,
	)
	if err := d.PollOnce(context.Background()); err != nil {
		t.Fatalf(
			"PollOnce() error: %v",
			err,
		)
	}

	srv := httptest.NewServer(d.Handler())
	defer srv.Close()

	client := api.NewClient(
		srv.URL,
		srv.Client(),
	)

	health, err := client.Health(context.Background())
	if err != nil {
		t.Fatalf(
			"Health() error: %v",
			err,
		)
	}
	if health.Status != "ok" {
		t.Errorf(
			"health.Status = %q, want ok",
			health.Status,
		)
	}

	status, err := client.Status(context.Background())
	if err != nil {
		t.Fatalf(
			"Status() error: %v",
			err,
		)
	}
	if !status.Timestamp.Equal(now) {
		t.Errorf(
			"status.Timestamp = %v, want %v",
			status.Timestamp,
			now,
		)
	}
	if len(status.Host.Interfaces) != 2 {
		t.Fatalf(
			"len(Host.Interfaces) = %d, want 2 (en0, utun3)",
			len(status.Host.Interfaces),
		)
	}
	if len(status.Host.LocalVPNs) != 1 || status.Host.LocalVPNs[0].Name != "NetBird" {
		t.Errorf(
			"Host.LocalVPNs = %+v, want [NetBird]",
			status.Host.LocalVPNs,
		)
	}
	if status.Host.DefaultRoute.Interface != "en0" || status.Host.DefaultRoute.Gateway != "192.168.1.1" {
		t.Errorf(
			"Host.DefaultRoute = %+v, want en0/192.168.1.1",
			status.Host.DefaultRoute,
		)
	}
	if len(status.Host.DNSServers) != 1 || status.Host.DNSServers[0] != "192.168.2.1" {
		t.Errorf(
			"Host.DNSServers = %v, want [192.168.2.1]",
			status.Host.DNSServers,
		)
	}

	// Simulate Local VPN disconnect and verify event recorded + updated status.
	clk.Advance(5 * time.Second)
	probe.interfaces = probe.interfaces[:1]
	if err := d.PollOnce(context.Background()); err != nil {
		t.Fatalf(
			"second PollOnce() error: %v",
			err,
		)
	}

	status2, err := client.Status(context.Background())
	if err != nil {
		t.Fatalf(
			"second Status() error: %v",
			err,
		)
	}
	if len(status2.Host.LocalVPNs) != 0 {
		t.Errorf(
			"expected 0 LocalVPNs after disconnect, got %+v",
			status2.Host.LocalVPNs,
		)
	}
	evs := store.List(0)
	if len(evs) != 1 || evs[0].Type != events.TypeVPNDown {
		t.Errorf(
			"events = %+v, want 1 vpn.down event",
			evs,
		)
	}
}

func TestClientReturnsUnreachableWhenDaemonStopped(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(nil)
	url := srv.URL
	srv.Close()

	client := api.NewClient(
		url,
		nil,
	)
	_, err := client.Status(context.Background())
	if !errors.Is(err, api.ErrDaemonUnreachable) {
		t.Fatalf(
			"Status() err = %v, want ErrDaemonUnreachable",
			err,
		)
	}
}

func TestDaemonStatusIncludesCanariesAndEmitsEvents(t *testing.T) {
	t.Parallel()

	var corpStatus atomic.Int32
	corpStatus.Store(http.StatusOK)
	corpSrv := httptest.NewServer(http.HandlerFunc(func(
		w http.ResponseWriter,
		_ *http.Request,
	) {
		w.WriteHeader(int(corpStatus.Load()))
	}))
	defer corpSrv.Close()

	ruSrv := httptest.NewServer(http.HandlerFunc(func(
		w http.ResponseWriter,
		_ *http.Request,
	) {
		w.WriteHeader(http.StatusOK)
	}))
	defer ruSrv.Close()

	now := time.Date(
		2026,
		time.March,
		15,
		18,
		0,
		0,
		0,
		time.UTC,
	)
	clk := clock.NewFake(now)
	store := events.NewRingStore(100)
	probe := &stubHostProbe{
		interfaces: []host.Interface{
			{
				Name:       "en0",
				IPv4:       []string{"192.168.1.42"},
				IPv6:       nil,
				IsUp:       true,
				IsLoopback: false,
			},
			{
				Name:       "utun3",
				IPv4:       []string{"100.64.5.6"},
				IPv6:       nil,
				IsUp:       true,
				IsLoopback: false,
			},
		},
		defaultRoute: host.Route{
			Interface: "utun3",
			Gateway:   "",
		},
		dnsServers: []string{"192.168.2.1"},
		processes:  []string{"/usr/local/bin/netbird"},
	}

	cfg := config.Default()
	cfg.Router.ClashURL = ""
	cfg.Canaries = []config.CanaryConfig{
		{
			Name:          "corp",
			URL:           corpSrv.URL,
			ExpectedVia:   "netbird",
			SlowThreshold: 500 * time.Millisecond,
		},
		{
			Name:          "ru-direct",
			URL:           ruSrv.URL,
			ExpectedVia:   "direct",
			SlowThreshold: 500 * time.Millisecond,
		},
	}

	d := daemon.New(
		cfg,
		probe,
		store,
		clk,
	)
	if err := d.PollOnce(context.Background()); err != nil {
		t.Fatalf(
			"PollOnce() error: %v",
			err,
		)
	}

	srv := httptest.NewServer(d.Handler())
	defer srv.Close()

	client := api.NewClient(
		srv.URL,
		srv.Client(),
	)

	status, err := client.Status(context.Background())
	if err != nil {
		t.Fatalf(
			"Status() error: %v",
			err,
		)
	}

	if len(status.Canaries) != 2 {
		t.Fatalf(
			"len(status.Canaries) = %d, want 2: %+v",
			len(status.Canaries),
			status.Canaries,
		)
	}
	if status.Canaries[0].Name != "corp" || status.Canaries[0].Status != canary.StatusOK {
		t.Errorf(
			"Canaries[0] = %+v, want corp OK",
			status.Canaries[0],
		)
	}
	if status.Canaries[1].Name != "ru-direct" || status.Canaries[1].Status != canary.StatusWrongRoute {
		t.Errorf(
			"Canaries[1] = %+v, want ru-direct WRONG_ROUTE",
			status.Canaries[1],
		)
	}

	// Simulate corp outage and verify canary.down event + updated status.
	clk.Advance(1 * time.Minute)
	corpStatus.Store(http.StatusServiceUnavailable)
	if err := d.PollOnce(context.Background()); err != nil {
		t.Fatalf(
			"second PollOnce() error: %v",
			err,
		)
	}

	status2, err := client.Status(context.Background())
	if err != nil {
		t.Fatalf(
			"second Status() error: %v",
			err,
		)
	}
	if status2.Canaries[0].Status != canary.StatusFail {
		t.Errorf(
			"Canaries[0].Status = %q, want FAIL",
			status2.Canaries[0].Status,
		)
	}

	evs := store.List(0)
	if len(evs) != 1 || evs[0].Type != events.TypeCanaryDown || evs[0].Target != "corp" {
		t.Errorf(
			"events = %+v, want 1 canary.down event for corp",
			evs,
		)
	}
}

func TestDaemonStatusIncludesRouterOnlineAndOfflineDegradation(t *testing.T) {
	t.Parallel()

	var gotAuth atomic.Value
	clashSrv := httptest.NewServer(http.HandlerFunc(func(
		w http.ResponseWriter,
		r *http.Request,
	) {
		gotAuth.Store(r.Header.Get("Authorization"))
		w.Header().Set(
			"Content-Type",
			"application/json",
		)
		switch r.URL.Path {
		case "/proxies":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"proxies": map[string]any{
					"MAIN-out": map[string]any{
						"name":  "MAIN-out",
						"type":  "VLESS",
						"alive": true,
					},
					"RUSSIA-out": map[string]any{
						"name":  "RUSSIA-out",
						"type":  "Selector",
						"alive": true,
					},
					"direct": map[string]any{
						"name": "direct",
						"type": "Direct",
					},
				},
			})
		case "/proxies/MAIN-out/delay":
			_ = json.NewEncoder(w).Encode(map[string]any{"delay": 80})
		case "/proxies/RUSSIA-out/delay":
			_ = json.NewEncoder(w).Encode(map[string]any{"delay": 620})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer clashSrv.Close()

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
	store := events.NewRingStore(100)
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

	cfg := config.Default()
	cfg.Router.ClashURL = clashSrv.URL
	cfg.Router.Secret = "my-secret"

	d := daemon.New(
		cfg,
		probe,
		store,
		clk,
		daemon.WithRouterHTTPClient(clashSrv.Client()),
	)
	if err := d.PollOnce(context.Background()); err != nil {
		t.Fatalf(
			"PollOnce() error: %v",
			err,
		)
	}

	daemonSrv := httptest.NewServer(d.Handler())
	defer daemonSrv.Close()

	client := api.NewClient(
		daemonSrv.URL,
		daemonSrv.Client(),
	)

	status, err := client.Status(context.Background())
	if err != nil {
		t.Fatalf(
			"Status() error: %v",
			err,
		)
	}
	if auth, _ := gotAuth.Load().(string); auth != "Bearer my-secret" {
		t.Errorf(
			"Clash Authorization header = %q, want Bearer my-secret",
			auth,
		)
	}
	if status.Router == nil {
		t.Fatal("expected status.Router to be populated, got nil")
	}
	if status.Router.State != router.StateOnline {
		t.Fatalf(
			"status.Router.State = %q, want ONLINE",
			status.Router.State,
		)
	}
	if len(status.Router.Outbounds) != 2 {
		t.Fatalf(
			"len(status.Router.Outbounds) = %d, want 2",
			len(status.Router.Outbounds),
		)
	}
	if status.Router.Outbounds[0].Name != "MAIN-out" || status.Router.Outbounds[0].Status != router.OutboundOK {
		t.Errorf(
			"Outbounds[0] = %+v, want MAIN-out OK",
			status.Router.Outbounds[0],
		)
	}
	if status.Router.Outbounds[1].Name != "RUSSIA-out" || status.Router.Outbounds[1].Status != router.OutboundSLOW {
		t.Errorf(
			"Outbounds[1] = %+v, want RUSSIA-out SLOW",
			status.Router.Outbounds[1],
		)
	}

	// Simulate router becoming unreachable (leaving home network).
	clashSrv.Close()
	clk.Advance(30 * time.Second)
	if err := d.PollOnce(context.Background()); err != nil {
		t.Fatalf(
			"PollOnce() while router offline should not fail: %v",
			err,
		)
	}

	statusOffline, err := client.Status(context.Background())
	if err != nil {
		t.Fatalf(
			"Status() while router offline error: %v",
			err,
		)
	}
	if statusOffline.Router == nil || statusOffline.Router.State != router.StateOffline {
		t.Fatalf(
			"statusOffline.Router = %+v, want OFFLINE",
			statusOffline.Router,
		)
	}
	if statusOffline.Host.DefaultRoute.Interface != "en0" {
		t.Errorf(
			"Host status degraded unexpectedly when router offline: %+v",
			statusOffline.Host,
		)
	}

	evs := store.List(0)
	if len(evs) != 1 || evs[0].Type != events.TypeRouterOffline {
		t.Errorf(
			"events = %+v, want 1 router.offline event",
			evs,
		)
	}
}

func TestDaemonRunPerformsInitialCanaryPoll(t *testing.T) {
	t.Parallel()

	canarySrv := httptest.NewServer(http.HandlerFunc(func(
		w http.ResponseWriter,
		_ *http.Request,
	) {
		w.WriteHeader(http.StatusOK)
	}))
	defer canarySrv.Close()

	ln, err := net.Listen(
		"tcp",
		"127.0.0.1:0",
	)
	if err != nil {
		t.Fatalf(
			"net.Listen error: %v",
			err,
		)
	}
	tcpAddr, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		_ = ln.Close()
		t.Fatalf("unexpected listener address type %T", ln.Addr())
	}
	port := tcpAddr.Port
	_ = ln.Close()

	clk := clock.NewFake(time.Date(
		2026,
		time.March,
		15,
		18,
		0,
		0,
		0,
		time.UTC,
	))
	store := events.NewRingStore(50)
	probe := &stubHostProbe{
		interfaces: []host.Interface{
			{
				Name:       "en0",
				IPv4:       []string{"192.168.2.50"},
				IPv6:       nil,
				IsUp:       true,
				IsLoopback: false,
			},
		},
		defaultRoute: host.Route{
			Interface: "en0",
			Gateway:   "192.168.2.1",
		},
		dnsServers: []string{"192.168.2.1"},
		processes:  nil,
	}

	cfg := config.Default()
	cfg.Daemon.Host = "127.0.0.1"
	cfg.Daemon.Port = port
	cfg.Router.ClashURL = ""
	cfg.CanaryPollInterval = 60 * time.Second
	cfg.Canaries = []config.CanaryConfig{
		{
			Name:          "startup-canary",
			URL:           canarySrv.URL,
			ExpectedVia:   "direct",
			SlowThreshold: 500 * time.Millisecond,
		},
	}

	d := daemon.New(
		cfg,
		probe,
		store,
		clk,
		daemon.WithCanaryHTTPClient(canarySrv.Client()),
	)

	runCtx, cancel := context.WithCancel(context.Background())
	defer cancel()

	runErrCh := make(
		chan error,
		1,
	)
	go func() {
		runErrCh <- d.Run(runCtx)
	}()

	client := api.NewClient(
		cfg.Daemon.BaseURL(),
		nil,
	)

	deadline := time.Now().Add(3 * time.Second)
	var lastStatus api.StatusResponse
	for time.Now().Before(deadline) {
		status, statusErr := client.Status(context.Background())
		if statusErr == nil && len(status.Canaries) == 1 {
			lastStatus = status
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	cancel()
	if runErr := <-runErrCh; runErr != nil {
		t.Fatalf(
			"daemon.Run() returned unexpected error: %v",
			runErr,
		)
	}

	if len(lastStatus.Canaries) != 1 {
		t.Fatalf(
			"expected initial canary poll on startup without advancing clock, got %+v",
			lastStatus.Canaries,
		)
	}
	if lastStatus.Canaries[0].Name != "startup-canary" || lastStatus.Canaries[0].Status != canary.StatusOK {
		t.Errorf(
			"Canaries[0] = %+v, want startup-canary OK",
			lastStatus.Canaries[0],
		)
	}
}
