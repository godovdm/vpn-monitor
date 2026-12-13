package egress_test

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

	"github.com/godovdm/vpn-monitor/internal/clock"
	"github.com/godovdm/vpn-monitor/internal/egress"
	"github.com/godovdm/vpn-monitor/internal/events"
	"github.com/godovdm/vpn-monitor/internal/host"
	"github.com/godovdm/vpn-monitor/internal/router"
)

func TestMonitorLocalVPNEgressAndEndpointGeoIPAndTCPProbe(t *testing.T) {
	t.Parallel()

	// Start a local TCP listener to act as a reachable Outbound Endpoint.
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

	ipinfoSrv := httptest.NewServer(
		http.HandlerFunc(
			func(
				w http.ResponseWriter,
				r *http.Request,
			) {
				w.Header().Set(
					"Content-Type",
					"application/json",
				)
				switch r.URL.Path {
				case "/json":
					_ = json.NewEncoder(w).Encode(map[string]string{
						"ip":      "198.51.100.7",
						"country": "DE",
						"city":    "Frankfurt",
						"org":     "AS64501 NetBird Exit",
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

	now := time.Date(
		2026,
		time.March,
		15,
		14,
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

	probe := &fakeNetProbe{
		mu:         sync.Mutex{},
		httpCalls:  nil,
		dialCalls:  nil,
		httpClient: ipinfoSrv.Client(),
		dialFn: func(
			ctx context.Context,
			_ string,
			addr string,
		) (net.Conn, error) {
			if addr == "185.220.101.1:443" {
				// Route fake endpoint TCP check to our local listener.
				var d net.Dialer
				return d.DialContext(
					ctx,
					"tcp",
					ln.Addr().String(),
				)
			}
			return nil, errors.New("connection refused")
		},
	}

	resolver := egress.NewResolver(
		probe,
		clk,
		egress.WithIPInfoBaseURL(ipinfoSrv.URL),
	)

	monitor := egress.NewMonitor(
		resolver,
		probe,
		map[string]string{
			"MAIN-out": "185.220.101.1:443",
		},
		func() []host.LocalVPN {
			return []host.LocalVPN{
				{
					Name:      "NetBird",
					Kind:      host.VPNKindNetBird,
					Interface: "utun3",
					IPv4:      "100.64.5.6",
				},
			}
		},
		nil,
		nil,
		store,
		clk,
		egress.WithPhysicalInterface("en0"),
	)

	snap := monitor.Poll(context.Background())

	vpnInfo, ok := snap.LocalVPNs["utun3"]
	if !ok {
		t.Fatalf(
			"missing LocalVPN egress for utun3: %+v",
			snap.LocalVPNs,
		)
	}
	if vpnInfo.IP != "198.51.100.7" || vpnInfo.Country != "DE" {
		t.Errorf(
			"LocalVPN egress = %+v, want 198.51.100.7 / DE",
			vpnInfo,
		)
	}

	obInfo, ok := snap.Outbounds["MAIN-out"]
	if !ok {
		t.Fatalf(
			"missing Outbound egress for MAIN-out: %+v",
			snap.Outbounds,
		)
	}
	if obInfo.IP != "185.220.101.1" || obInfo.Country != "NL" || obInfo.City != "Amsterdam" {
		t.Errorf(
			"Outbound egress = %+v, want 185.220.101.1 / NL / Amsterdam",
			obInfo,
		)
	}

	ep, ok := snap.Endpoints["MAIN-out"]
	if !ok {
		t.Fatalf(
			"missing EndpointStatus for MAIN-out: %+v",
			snap.Endpoints,
		)
	}
	if ep.Status != egress.EndpointOK {
		t.Errorf(
			"Endpoint status = %q, want OK (err=%q)",
			ep.Status,
			ep.LastError,
		)
	}
	if ep.Interface != "en0" {
		t.Errorf(
			"Endpoint interface = %q, want en0",
			ep.Interface,
		)
	}

	dials := probe.dialHistory()
	if len(dials) != 1 || dials[0].iface != "en0" || dials[0].addr != "185.220.101.1:443" {
		t.Errorf(
			"dial calls = %+v, want [{en0 185.220.101.1:443}]",
			dials,
		)
	}
}

func TestMonitorEndpointDownAndRecoveredEventsWithDuration(t *testing.T) {
	t.Parallel()

	var reachable atomic.Bool
	reachable.Store(true)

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

	now := time.Date(
		2026,
		time.March,
		15,
		15,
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

	probe := &fakeNetProbe{
		mu:         sync.Mutex{},
		httpCalls:  nil,
		dialCalls:  nil,
		httpClient: http.DefaultClient,
		dialFn: func(
			ctx context.Context,
			_ string,
			_ string,
		) (net.Conn, error) {
			if !reachable.Load() {
				return nil, errors.New("i/o timeout")
			}
			var d net.Dialer
			return d.DialContext(
				ctx,
				"tcp",
				ln.Addr().String(),
			)
		},
	}

	// Point ipinfo at a closed server so endpoint TCP test stays focused on TCP reachability.
	closedSrv := httptest.NewServer(nil)
	closedURL := closedSrv.URL
	closedSrv.Close()

	resolver := egress.NewResolver(
		probe,
		clk,
		egress.WithIPInfoBaseURL(closedURL),
		egress.WithCloudflareTraceURL(closedURL),
	)

	monitor := egress.NewMonitor(
		resolver,
		probe,
		map[string]string{
			"MAIN-out": "185.220.101.1:443",
		},
		nil,
		nil,
		nil,
		store,
		clk,
		egress.WithPhysicalInterface("en0"),
	)

	// Poll 1: initial OK -> no events.
	snap1 := monitor.Poll(context.Background())
	if snap1.Endpoints["MAIN-out"].Status != egress.EndpointOK {
		t.Fatalf(
			"poll 1 status = %q, want OK",
			snap1.Endpoints["MAIN-out"].Status,
		)
	}
	if len(store.List(0)) != 0 {
		t.Fatalf(
			"poll 1 events = %+v, want none",
			store.List(0),
		)
	}

	// Poll 2: endpoint becomes unreachable -> endpoint.down.
	reachable.Store(false)
	clk.Advance(1 * time.Minute)
	snap2 := monitor.Poll(context.Background())
	if snap2.Endpoints["MAIN-out"].Status != egress.EndpointUnreachable {
		t.Fatalf(
			"poll 2 status = %q, want UNREACHABLE",
			snap2.Endpoints["MAIN-out"].Status,
		)
	}

	// Poll 3: still unreachable -> no duplicate endpoint.down event.
	clk.Advance(1 * time.Minute)
	_ = monitor.Poll(context.Background())

	// Poll 4: endpoint recovers after 3m30s total outage -> endpoint.recovered with Duration.
	reachable.Store(true)
	clk.Advance(2*time.Minute + 30*time.Second)
	snap4 := monitor.Poll(context.Background())
	if snap4.Endpoints["MAIN-out"].Status != egress.EndpointOK {
		t.Fatalf(
			"poll 4 status = %q, want OK",
			snap4.Endpoints["MAIN-out"].Status,
		)
	}

	evs := store.List(0)
	if len(evs) != 2 {
		t.Fatalf(
			"got %d events, want 2: %+v",
			len(evs),
			evs,
		)
	}
	if evs[0].Type != events.TypeEndpointDown || evs[0].Target != "MAIN-out" {
		t.Errorf(
			"event[0] = %+v, want endpoint.down / MAIN-out",
			evs[0],
		)
	}
	wantDuration := 3*time.Minute + 30*time.Second
	if evs[1].Type != events.TypeEndpointRecovered || evs[1].Target != "MAIN-out" || evs[1].Duration != wantDuration {
		t.Errorf(
			"event[1] = %+v, want endpoint.recovered / MAIN-out / duration=%v",
			evs[1],
			wantDuration,
		)
	}
}

func TestMonitorAttributesOutboundEgressFromClashConnections(t *testing.T) {
	t.Parallel()

	ipinfoSrv := httptest.NewServer(
		http.HandlerFunc(
			func(
				w http.ResponseWriter,
				_ *http.Request,
			) {
				w.Header().Set(
					"Content-Type",
					"application/json",
				)
				_ = json.NewEncoder(w).Encode(map[string]string{
					"ip":      "45.83.220.10",
					"country": "FI",
					"city":    "Helsinki",
					"org":     "AS202425 Finland Exit",
				})
			},
		),
	)
	defer ipinfoSrv.Close()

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

	clashSrv := httptest.NewServer(
		http.HandlerFunc(
			func(
				w http.ResponseWriter,
				r *http.Request,
			) {
				if r.URL.Path != "/connections" {
					http.NotFound(
						w,
						r,
					)
					return
				}
				w.Header().Set(
					"Content-Type",
					"application/json",
				)
				_ = json.NewEncoder(w).Encode(router.ConnectionsResponse{
					DownloadTotal: 1024,
					UploadTotal:   512,
					Connections: []router.Connection{
						{
							ID: "conn-1",
							Metadata: router.ConnectionMetadata{
								Network:         "tcp",
								Type:            "tproxy",
								SourceIP:        "192.168.2.213",
								DestinationIP:   "127.0.0.1",
								SourcePort:      "54321",
								DestinationPort: "80",
								Host:            "127.0.0.1",
								DNSMode:         "",
								ProcessPath:     "",
							},
							Upload:      100,
							Download:    200,
							Start:       now,
							Chains:      []string{"MAIN-out", "GLOBAL"},
							Rule:        "RuleSet",
							RulePayload: "podkop",
						},
					},
				})
			},
		),
	)
	defer clashSrv.Close()

	clk := clock.NewFake(now)
	store := events.NewRingStore(
		50,
		events.WithClock(clk),
	)
	probe := &fakeNetProbe{
		mu:         sync.Mutex{},
		httpCalls:  nil,
		dialCalls:  nil,
		httpClient: ipinfoSrv.Client(),
		dialFn:     nil,
	}

	resolver := egress.NewResolver(
		probe,
		clk,
		egress.WithIPInfoBaseURL(ipinfoSrv.URL),
	)
	clashClient := router.NewClient(
		clashSrv.URL,
		"",
		clashSrv.Client(),
	)

	monitor := egress.NewMonitor(
		resolver,
		probe,
		nil,
		nil,
		clashClient,
		func() *router.Snapshot {
			return &router.Snapshot{
				State:    router.StateOnline,
				ClashURL: clashSrv.URL,
				Outbounds: []router.Outbound{
					{
						Name:                "MAIN-out",
						Type:                "VLESS",
						Status:              router.OutboundOK,
						LatencyMs:           45,
						ConsecutiveFailures: 0,
						LastError:           "",
						LastFailure:         nil,
						LastChecked:         now,
					},
				},
				LastError: "",
				UpdatedAt: now,
			}
		},
		store,
		clk,
		egress.WithPhysicalInterface("en0"),
	)

	snap := monitor.Poll(context.Background())

	info, ok := snap.Outbounds["MAIN-out"]
	if !ok {
		t.Fatalf(
			"expected MAIN-out egress attributed from Clash /connections, got %+v",
			snap.Outbounds,
		)
	}
	if info.IP != "45.83.220.10" || info.Country != "FI" || info.City != "Helsinki" {
		t.Errorf(
			"attributed egress = %+v, want 45.83.220.10 / FI / Helsinki",
			info,
		)
	}
}

func TestMonitorRetainsAttributedRouterEgressAcrossCachedPollsAndInFlightProbe(t *testing.T) {
	t.Parallel()

	now := time.Date(
		2026,
		time.March,
		15,
		16,
		30,
		0,
		0,
		time.UTC,
	)

	var probeActive atomic.Bool
	var probeObserved atomic.Bool
	var activeOutbound atomic.Value
	activeOutbound.Store("MAIN-out")

	ipinfoSrv := httptest.NewServer(
		http.HandlerFunc(
			func(
				w http.ResponseWriter,
				_ *http.Request,
			) {
				probeActive.Store(true)
				defer probeActive.Store(false)

				// Keep the HTTP probe open briefly so the concurrent Clash /connections
				// poller observes the active connection before it closes.
				deadline := time.Now().Add(400 * time.Millisecond)
				for !probeObserved.Load() && time.Now().Before(deadline) {
					time.Sleep(10 * time.Millisecond)
				}

				w.Header().Set(
					"Content-Type",
					"application/json",
				)
				_ = json.NewEncoder(w).Encode(map[string]string{
					"ip":      "45.83.220.10",
					"country": "FI",
					"city":    "Helsinki",
					"org":     "AS24940 Hetzner",
				})
			},
		),
	)
	defer ipinfoSrv.Close()

	clashSrv := httptest.NewServer(
		http.HandlerFunc(
			func(
				w http.ResponseWriter,
				r *http.Request,
			) {
				if r.URL.Path != "/connections" {
					http.NotFound(
						w,
						r,
					)
					return
				}
				w.Header().Set(
					"Content-Type",
					"application/json",
				)

				// Only report the connection while the ipinfo.io probe is actively in flight.
				if !probeActive.Load() {
					_ = json.NewEncoder(w).Encode(router.ConnectionsResponse{
						DownloadTotal: 0,
						UploadTotal:   0,
						Connections:   []router.Connection{},
					})
					return
				}

				probeObserved.Store(true)
				obName, _ := activeOutbound.Load().(string)
				_ = json.NewEncoder(w).Encode(router.ConnectionsResponse{
					DownloadTotal: 1024,
					UploadTotal:   512,
					Connections: []router.Connection{
						{
							ID: "conn-live",
							Metadata: router.ConnectionMetadata{
								Network:         "tcp",
								Type:            "tproxy",
								SourceIP:        "192.168.2.213",
								DestinationIP:   "127.0.0.1",
								SourcePort:      "54321",
								DestinationPort: "80",
								Host:            "127.0.0.1",
								DNSMode:         "",
								ProcessPath:     "",
							},
							Upload:      100,
							Download:    200,
							Start:       now,
							Chains:      []string{obName, "GLOBAL"},
							Rule:        "RuleSet",
							RulePayload: "podkop",
						},
					},
				})
			},
		),
	)
	defer clashSrv.Close()

	clk := clock.NewFake(now)
	store := events.NewRingStore(
		50,
		events.WithClock(clk),
	)
	probe := &fakeNetProbe{
		mu:         sync.Mutex{},
		httpCalls:  nil,
		dialCalls:  nil,
		httpClient: ipinfoSrv.Client(),
		dialFn:     nil,
	}

	resolver := egress.NewResolver(
		probe,
		clk,
		egress.WithIPInfoBaseURL(ipinfoSrv.URL),
		egress.WithCacheTTL(30*time.Minute),
	)
	clashClient := router.NewClient(
		clashSrv.URL,
		"",
		clashSrv.Client(),
	)

	monitor := egress.NewMonitor(
		resolver,
		probe,
		nil,
		nil,
		clashClient,
		func() *router.Snapshot {
			return &router.Snapshot{
				State:    router.StateOnline,
				ClashURL: clashSrv.URL,
				Outbounds: []router.Outbound{
					{
						Name:                "MAIN-out",
						Type:                "VLESS",
						Status:              router.OutboundOK,
						LatencyMs:           45,
						ConsecutiveFailures: 0,
						LastError:           "",
						LastFailure:         nil,
						LastChecked:         now,
					},
					{
						Name:                "BACKUP-out",
						Type:                "VLESS",
						Status:              router.OutboundOK,
						LatencyMs:           60,
						ConsecutiveFailures: 0,
						LastError:           "",
						LastFailure:         nil,
						LastChecked:         now,
					},
				},
				LastError: "",
				UpdatedAt: now,
			}
		},
		store,
		clk,
		egress.WithPhysicalInterface("en0"),
	)

	// Poll 1: live probe is observed in Clash /connections while in flight.
	snap1 := monitor.Poll(context.Background())
	if got, ok := snap1.Outbounds["MAIN-out"]; !ok || got.IP != "45.83.220.10" {
		t.Fatalf(
			"Poll 1 Outbounds = %+v, want MAIN-out attributed to 45.83.220.10",
			snap1.Outbounds,
		)
	}

	// Poll 2 (10m later, within 30m cache TTL): ipinfo.io is cached so /connections is empty,
	// yet previously attributed MAIN-out egress must be retained.
	clk.Advance(10 * time.Minute)
	snap2 := monitor.Poll(context.Background())
	if got, ok := snap2.Outbounds["MAIN-out"]; !ok || got.IP != "45.83.220.10" {
		t.Fatalf(
			"Poll 2 (cached) Outbounds = %+v, want MAIN-out retained across cached poll",
			snap2.Outbounds,
		)
	}

	// Poll 3 (after cache invalidation): re-probes and attributes to BACKUP-out.
	probeObserved.Store(false)
	activeOutbound.Store("BACKUP-out")
	resolver.Invalidate()
	snap3 := monitor.Poll(context.Background())
	if _, stillOld := snap3.Outbounds["MAIN-out"]; stillOld {
		t.Errorf(
			"Poll 3 (post-invalidation) unexpectedly kept stale MAIN-out: %+v",
			snap3.Outbounds,
		)
	}
	if got, ok := snap3.Outbounds["BACKUP-out"]; !ok || got.IP != "45.83.220.10" {
		t.Fatalf(
			"Poll 3 (post-invalidation) Outbounds = %+v, want BACKUP-out attributed to 45.83.220.10",
			snap3.Outbounds,
		)
	}
}
