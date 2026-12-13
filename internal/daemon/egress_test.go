package daemon_test

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/godovdm/vpn-monitor/internal/api"
	"github.com/godovdm/vpn-monitor/internal/clock"
	"github.com/godovdm/vpn-monitor/internal/config"
	"github.com/godovdm/vpn-monitor/internal/daemon"
	"github.com/godovdm/vpn-monitor/internal/egress"
	"github.com/godovdm/vpn-monitor/internal/events"
	"github.com/godovdm/vpn-monitor/internal/host"
)

type stubNetProbe struct {
	httpClient *http.Client
	dialFn     func(ctx context.Context, iface string, addr string) (net.Conn, error)
}

func (s *stubNetProbe) DialTCPBound(
	ctx context.Context,
	iface string,
	addr string,
) (net.Conn, error) {
	if s.dialFn != nil {
		return s.dialFn(
			ctx,
			iface,
			addr,
		)
	}
	var d net.Dialer
	return d.DialContext(
		ctx,
		"tcp",
		addr,
	)
}

func (s *stubNetProbe) DoBoundHTTP(
	ctx context.Context,
	_ string,
	req *http.Request,
) (*http.Response, error) {
	hc := s.httpClient
	if hc == nil {
		hc = http.DefaultClient
	}
	return hc.Do(req.Clone(ctx))
}

type mutableHostProbe struct {
	mu           sync.RWMutex
	interfaces   []host.Interface
	defaultRoute host.Route
	dnsServers   []string
	processes    []string
}

func (m *mutableHostProbe) Interfaces(_ context.Context) ([]host.Interface, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.interfaces, nil
}

func (m *mutableHostProbe) DefaultRoute(_ context.Context) (host.Route, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.defaultRoute, nil
}

func (m *mutableHostProbe) DNSServers(_ context.Context) ([]string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.dnsServers, nil
}

func (m *mutableHostProbe) ProcessNames(_ context.Context) ([]string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.processes, nil
}

func (m *mutableHostProbe) RouteForHost(_ context.Context, _ string) (host.Route, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.defaultRoute, nil
}

func TestDaemonStatusIncludesEgressEndpointsAndEmitsEndpointEvents(t *testing.T) {
	t.Parallel()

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
	defer ln.Close()
	go func() {
		for {
			c, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			_ = c.Close()
		}
	}()

	var ipinfoHits atomic.Int32
	ipinfoSrv := httptest.NewServer(
		http.HandlerFunc(
			func(
				w http.ResponseWriter,
				r *http.Request,
			) {
				ipinfoHits.Add(1)
				w.Header().Set(
					"Content-Type",
					"application/json",
				)
				switch r.URL.Path {
				case "/json":
					_ = json.NewEncoder(w).Encode(map[string]string{
						"ip":      "198.51.100.9",
						"country": "DE",
						"city":    "Frankfurt",
						"org":     "AS64501 NetBird",
					})
				case "/185.220.101.1/json":
					_ = json.NewEncoder(w).Encode(map[string]string{
						"ip":      "185.220.101.1",
						"country": "NL",
						"city":    "Amsterdam",
						"org":     "AS12345 NL Host",
					})
				default:
					http.NotFound(
						w,
						r,
					)
				}
			},
		),
	)
	defer ipinfoSrv.Close()

	var endpointReachable atomic.Bool
	endpointReachable.Store(true)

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
	store := events.NewRingStore(
		100,
		events.WithClock(clk),
	)

	hProbe := &mutableHostProbe{
		mu: sync.RWMutex{},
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
			Interface: "en0",
			Gateway:   "192.168.1.1",
		},
		dnsServers: []string{"192.168.2.1"},
		processes:  []string{"netbird"},
	}

	nProbe := &stubNetProbe{
		httpClient: ipinfoSrv.Client(),
		dialFn: func(
			ctx context.Context,
			iface string,
			addr string,
		) (net.Conn, error) {
			if iface != "en0" {
				return nil, errors.New("unexpected interface: " + iface)
			}
			if !endpointReachable.Load() {
				return nil, errors.New("connection timed out")
			}
			var d net.Dialer
			return d.DialContext(
				ctx,
				"tcp",
				ln.Addr().String(),
			)
		},
	}

	cfg := config.Default()
	cfg.Router.ClashURL = ""
	cfg.Router.Endpoints = map[string]string{
		"MAIN-out": "185.220.101.1:443",
	}

	d := daemon.New(
		cfg,
		hProbe,
		store,
		clk,
		daemon.WithNetProbe(nProbe),
		daemon.WithEgressResolverOptions(
			egress.WithIPInfoBaseURL(ipinfoSrv.URL),
		),
	)

	if err := d.PollOnce(context.Background()); err != nil {
		t.Fatalf(
			"PollOnce 1 error: %v",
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
	if status.Egress == nil {
		t.Fatalf("status.Egress = nil, want populated snapshot")
	}
	if status.Egress.LocalVPNs["utun3"].IP != "198.51.100.9" {
		t.Errorf(
			"LocalVPN utun3 egress = %+v, want 198.51.100.9",
			status.Egress.LocalVPNs["utun3"],
		)
	}
	if status.Egress.Outbounds["MAIN-out"].Country != "NL" {
		t.Errorf(
			"Outbound MAIN-out egress = %+v, want NL",
			status.Egress.Outbounds["MAIN-out"],
		)
	}
	if status.Egress.Endpoints["MAIN-out"].Status != egress.EndpointOK {
		t.Errorf(
			"Endpoint MAIN-out status = %q, want OK",
			status.Egress.Endpoints["MAIN-out"].Status,
		)
	}

	// Simulate route change -> triggers automatic cache invalidation on next PollOnce.
	hitsAfterFirst := ipinfoHits.Load()
	hProbe.mu.Lock()
	hProbe.defaultRoute = host.Route{
		Interface: "en0",
		Gateway:   "192.168.1.254",
	}
	hProbe.mu.Unlock()

	endpointReachable.Store(false)
	clk.Advance(1 * time.Minute)
	if err := d.PollOnce(context.Background()); err != nil {
		t.Fatalf(
			"PollOnce 2 error: %v",
			err,
		)
	}
	if ipinfoHits.Load() <= hitsAfterFirst {
		t.Errorf(
			"expected egress cache invalidation after route.changed (hits=%d, before=%d)",
			ipinfoHits.Load(),
			hitsAfterFirst,
		)
	}

	// Recover endpoint after 2 minutes.
	endpointReachable.Store(true)
	clk.Advance(2 * time.Minute)
	if err := d.PollOnce(context.Background()); err != nil {
		t.Fatalf(
			"PollOnce 3 error: %v",
			err,
		)
	}

	evs, err := client.Events(
		context.Background(),
		0,
	)
	if err != nil {
		t.Fatalf(
			"Events() error: %v",
			err,
		)
	}

	var sawDown bool
	var sawRecovered bool
	for _, ev := range evs {
		if ev.Type == events.TypeEndpointDown && ev.Target == "MAIN-out" {
			sawDown = true
		}
		if ev.Type == events.TypeEndpointRecovered && ev.Target == "MAIN-out" && ev.Duration == 2*time.Minute {
			sawRecovered = true
		}
	}
	if !sawDown || !sawRecovered {
		t.Errorf(
			"expected endpoint.down and endpoint.recovered(2m) in events, got %+v",
			evs,
		)
	}
}
