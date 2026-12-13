package trace_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/godovdm/vpn-monitor/internal/clock"
	"github.com/godovdm/vpn-monitor/internal/egress"
	"github.com/godovdm/vpn-monitor/internal/host"
	"github.com/godovdm/vpn-monitor/internal/netprobe"
	"github.com/godovdm/vpn-monitor/internal/router"
	"github.com/godovdm/vpn-monitor/internal/trace"
)

type fakeHostProbe struct {
	routeByHost map[string]host.Route
	defaultRt   host.Route
	routeErr    error
}

func (f *fakeHostProbe) Interfaces(_ context.Context) ([]host.Interface, error) {
	return nil, nil
}

func (f *fakeHostProbe) DefaultRoute(_ context.Context) (host.Route, error) {
	return f.defaultRt, nil
}

func (f *fakeHostProbe) DNSServers(_ context.Context) ([]string, error) {
	return nil, nil
}

func (f *fakeHostProbe) ProcessNames(_ context.Context) ([]string, error) {
	return nil, nil
}

func (f *fakeHostProbe) RouteForHost(
	_ context.Context,
	target string,
) (host.Route, error) {
	if f.routeErr != nil {
		return host.Route{}, f.routeErr
	}
	if rt, ok := f.routeByHost[target]; ok {
		return rt, nil
	}
	return f.defaultRt, nil
}

type fakeProbeConn struct {
	port   int
	closed atomic.Bool
}

func (c *fakeProbeConn) LocalPort() int {
	return c.port
}

func (c *fakeProbeConn) Close() error {
	c.closed.Store(true)
	return nil
}

type fakeTraceProbe struct {
	mu            sync.Mutex
	lookupIPs     []string
	lookupDur     time.Duration
	lookupErr     error
	openConn      *fakeProbeConn
	openErr       error
	openCalls     int
	tcpDur        time.Duration
	tcpErr        error
	tlsDur        time.Duration
	tlsErr        error
	httpStatus    int
	httpDur       time.Duration
	httpErr       error
	boundHTTPFunc func(ctx context.Context, iface string, req *http.Request) (*http.Response, error)
}

func (f *fakeTraceProbe) LookupIP(
	_ context.Context,
	_ string,
) ([]string, time.Duration, error) {
	return f.lookupIPs, f.lookupDur, f.lookupErr
}

func (f *fakeTraceProbe) OpenProbe(
	_ context.Context,
	_ string,
	_ string,
) (netprobe.ProbeConn, error) {
	f.mu.Lock()
	f.openCalls++
	conn := f.openConn
	err := f.openErr
	f.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if conn == nil {
		conn = &fakeProbeConn{
			port:   54321,
			closed: atomic.Bool{},
		}
	}
	return conn, nil
}

func (f *fakeTraceProbe) ProbeTCP(
	_ context.Context,
	_ string,
) (time.Duration, error) {
	return f.tcpDur, f.tcpErr
}

func (f *fakeTraceProbe) ProbeTLS(
	_ context.Context,
	_ string,
	_ string,
) (time.Duration, error) {
	return f.tlsDur, f.tlsErr
}

func (f *fakeTraceProbe) ProbeHTTP(
	_ context.Context,
	_ string,
) (int, time.Duration, error) {
	return f.httpStatus, f.httpDur, f.httpErr
}

func (f *fakeTraceProbe) DialTCPBound(
	_ context.Context,
	_ string,
	_ string,
) (netprobe.ProbeConn, error) {
	return nil, errors.New("unused")
}

func TestEngineDNSClassifications(t *testing.T) {
	t.Parallel()

	baseTime := time.Date(
		2026,
		time.December,
		13,
		10,
		0,
		0,
		0,
		time.UTC,
	)

	cases := []struct {
		name           string
		ips            []string
		lookupErr      error
		stubIPs        []string
		wantDNSStatus  trace.DNSStatus
		wantNoteSubstr string
		wantReach      trace.ReachabilityStatus
		wantFailStage  string
	}{
		{
			name:           "normal routable IP",
			ips:            []string{"142.250.74.46"},
			lookupErr:      nil,
			stubIPs:        nil,
			wantDNSStatus:  trace.DNSStatusOK,
			wantNoteSubstr: "",
			wantReach:      trace.ReachabilityOK,
			wantFailStage:  "",
		},
		{
			name:           "sing-box fake-ip 198.18.0.0/15 is normal",
			ips:            []string{"198.18.0.42"},
			lookupErr:      nil,
			stubIPs:        nil,
			wantDNSStatus:  trace.DNSStatusFakeIP,
			wantNoteSubstr: "sing-box",
			wantReach:      trace.ReachabilityOK,
			wantFailStage:  "",
		},
		{
			name:           "sing-box fake-ip upper half 198.19.x.x",
			ips:            []string{"198.19.12.34"},
			lookupErr:      nil,
			stubIPs:        nil,
			wantDNSStatus:  trace.DNSStatusFakeIP,
			wantNoteSubstr: "fake-ip",
			wantReach:      trace.ReachabilityOK,
			wantFailStage:  "",
		},
		{
			name:           "builtin stub 0.0.0.0",
			ips:            []string{"0.0.0.0"},
			lookupErr:      nil,
			stubIPs:        nil,
			wantDNSStatus:  trace.DNSStatusStub,
			wantNoteSubstr: "stub",
			wantReach:      trace.ReachabilityFail,
			wantFailStage:  "dns",
		},
		{
			name:           "builtin stub 127.0.0.1",
			ips:            []string{"127.0.0.1"},
			lookupErr:      nil,
			stubIPs:        nil,
			wantDNSStatus:  trace.DNSStatusStub,
			wantNoteSubstr: "stub",
			wantReach:      trace.ReachabilityFail,
			wantFailStage:  "dns",
		},
		{
			name:           "builtin stub ::",
			ips:            []string{"::"},
			lookupErr:      nil,
			stubIPs:        nil,
			wantDNSStatus:  trace.DNSStatusStub,
			wantNoteSubstr: "stub",
			wantReach:      trace.ReachabilityFail,
			wantFailStage:  "dns",
		},
		{
			name:           "user-configured stub IP",
			ips:            []string{"10.10.10.10"},
			lookupErr:      nil,
			stubIPs:        []string{"10.10.10.10"},
			wantDNSStatus:  trace.DNSStatusStub,
			wantNoteSubstr: "stub",
			wantReach:      trace.ReachabilityFail,
			wantFailStage:  "dns",
		},
		{
			name:           "DNS error",
			ips:            nil,
			lookupErr:      errors.New("no such host"),
			stubIPs:        nil,
			wantDNSStatus:  trace.DNSStatusError,
			wantNoteSubstr: "",
			wantReach:      trace.ReachabilityFail,
			wantFailStage:  "dns",
		},
	}

	for _, tc := range cases {
		t.Run(
			tc.name,
			func(t *testing.T) {
				t.Parallel()

				clk := clock.NewFake(baseTime)
				hp := &fakeHostProbe{
					routeByHost: nil,
					defaultRt: host.Route{
						Interface: "en0",
						Gateway:   "192.168.2.1",
					},
					routeErr: nil,
				}
				tp := &fakeTraceProbe{
					mu:            sync.Mutex{},
					lookupIPs:     tc.ips,
					lookupDur:     14 * time.Millisecond,
					lookupErr:     tc.lookupErr,
					openConn:      nil,
					openErr:       nil,
					openCalls:     0,
					tcpDur:        10 * time.Millisecond,
					tcpErr:        nil,
					tlsDur:        15 * time.Millisecond,
					tlsErr:        nil,
					httpStatus:    http.StatusOK,
					httpDur:       20 * time.Millisecond,
					httpErr:       nil,
					boundHTTPFunc: nil,
				}

				engine := trace.NewEngine(
					trace.Dependencies{
						HostProbe: hp,
						HostSnapshot: func() host.Snapshot {
							return host.Snapshot{
								Interfaces:   nil,
								LocalVPNs:    nil,
								DefaultRoute: hp.defaultRt,
								DNSServers:   []string{"192.168.2.1"},
								UpdatedAt:    baseTime,
							}
						},
						RouterClient:   nil,
						RouterSnapshot: nil,
						EgressResolver: nil,
						EgressSnapshot: nil,
						TraceProbe:     tp,
						Clock:          clk,
					},
					trace.WithStubIPs(tc.stubIPs),
					trace.WithHoldTimeout(50*time.Millisecond),
					trace.WithPollInterval(10*time.Millisecond),
				)

				res, err := engine.Trace(
					context.Background(),
					"google.com",
				)
				if err != nil {
					t.Fatalf(
						"Trace error: %v",
						err,
					)
				}

				if res.DNS.Status != tc.wantDNSStatus {
					t.Errorf(
						"DNS.Status = %q, want %q",
						res.DNS.Status,
						tc.wantDNSStatus,
					)
				}
				if tc.wantNoteSubstr != "" && !strings.Contains(
					strings.ToLower(res.DNS.Note),
					strings.ToLower(tc.wantNoteSubstr),
				) {
					t.Errorf(
						"DNS.Note = %q, want substring %q",
						res.DNS.Note,
						tc.wantNoteSubstr,
					)
				}
				if res.DNS.Server != "192.168.2.1" {
					t.Errorf(
						"DNS.Server = %q, want %q",
						res.DNS.Server,
						"192.168.2.1",
					)
				}
				if res.Reachability.Status != tc.wantReach {
					t.Errorf(
						"Reachability.Status = %q, want %q",
						res.Reachability.Status,
						tc.wantReach,
					)
				}
				if res.Reachability.FailureStage != tc.wantFailStage {
					t.Errorf(
						"Reachability.FailureStage = %q, want %q",
						res.Reachability.FailureStage,
						tc.wantFailStage,
					)
				}
			},
		)
	}
}

func TestEngineLocalVPNBypassStopsRouterTracingAndResolvesUtunEgress(t *testing.T) {
	t.Parallel()

	baseTime := time.Date(
		2026,
		time.December,
		13,
		10,
		0,
		0,
		0,
		time.UTC,
	)
	clk := clock.NewFake(baseTime)

	var clashCalls atomic.Int32
	clashSrv := httptest.NewServer(
		http.HandlerFunc(
			func(
				w http.ResponseWriter,
				_ *http.Request,
			) {
				clashCalls.Add(1)
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"connections":[]}`))
			},
		),
	)
	defer clashSrv.Close()

	hp := &fakeHostProbe{
		routeByHost: map[string]host.Route{
			"100.80.1.5": {
				Interface: "utun3",
				Gateway:   "",
			},
		},
		defaultRt: host.Route{
			Interface: "en0",
			Gateway:   "192.168.2.1",
		},
		routeErr: nil,
	}

	tp := &fakeTraceProbe{
		mu:            sync.Mutex{},
		lookupIPs:     []string{"100.80.1.5"},
		lookupDur:     5 * time.Millisecond,
		lookupErr:     nil,
		openConn:      nil,
		openErr:       nil,
		openCalls:     0,
		tcpDur:        12 * time.Millisecond,
		tcpErr:        nil,
		tlsDur:        18 * time.Millisecond,
		tlsErr:        nil,
		httpStatus:    http.StatusOK,
		httpDur:       15 * time.Millisecond,
		httpErr:       nil,
		boundHTTPFunc: nil,
	}

	clashClient := router.NewClient(
		clashSrv.URL,
		"",
		clashSrv.Client(),
	)

	engine := trace.NewEngine(
		trace.Dependencies{
			HostProbe: hp,
			HostSnapshot: func() host.Snapshot {
				return host.Snapshot{
					Interfaces: nil,
					LocalVPNs: []host.LocalVPN{
						{
							Name:      "NetBird",
							Kind:      host.VPNKindNetBird,
							Interface: "utun3",
							IPv4:      "100.64.0.10",
						},
					},
					DefaultRoute: hp.defaultRt,
					DNSServers:   []string{"100.64.0.1"},
					UpdatedAt:    baseTime,
				}
			},
			RouterClient: clashClient,
			RouterSnapshot: func() *router.Snapshot {
				return &router.Snapshot{
					State:     router.StateOnline,
					ClashURL:  clashSrv.URL,
					Outbounds: nil,
					LastError: "",
					UpdatedAt: baseTime,
				}
			},
			EgressResolver: nil,
			EgressSnapshot: func() *egress.Snapshot {
				return &egress.Snapshot{
					LocalVPNs: map[string]egress.Info{
						"utun3": {
							IP:        "195.20.30.40",
							Country:   "DE",
							City:      "Frankfurt",
							ASN:       "AS24940",
							Org:       "Hetzner",
							Source:    "ipinfo.io",
							FetchedAt: baseTime,
						},
					},
					Outbounds: nil,
					Endpoints: nil,
					UpdatedAt: baseTime,
				}
			},
			TraceProbe: tp,
			Clock:      clk,
		},
	)

	res, err := engine.Trace(
		context.Background(),
		"corp.internal",
	)
	if err != nil {
		t.Fatalf(
			"Trace error: %v",
			err,
		)
	}

	if res.Mac.Interface != "utun3" {
		t.Errorf(
			"Mac.Interface = %q, want %q",
			res.Mac.Interface,
			"utun3",
		)
	}
	if res.Mac.LocalVPN != "NetBird" {
		t.Errorf(
			"Mac.LocalVPN = %q, want %q",
			res.Mac.LocalVPN,
			"NetBird",
		)
	}
	if res.Mac.LocalVPNBypassed {
		t.Errorf("Mac.LocalVPNBypassed = true, want false")
	}
	if res.Router.Status != trace.RouterStatusBypassed {
		t.Errorf(
			"Router.Status = %q, want %q",
			res.Router.Status,
			trace.RouterStatusBypassed,
		)
	}
	if res.Router.BypassedBy != "NetBird" {
		t.Errorf(
			"Router.BypassedBy = %q, want %q",
			res.Router.BypassedBy,
			"NetBird",
		)
	}
	if clashCalls.Load() != 0 {
		t.Errorf(
			"Clash /connections calls = %d, want 0 when bypassed by Local VPN",
			clashCalls.Load(),
		)
	}
	if tp.openCalls != 0 {
		t.Errorf(
			"OpenProbe calls = %d, want 0 when bypassed by Local VPN",
			tp.openCalls,
		)
	}
	if res.Egress == nil || res.Egress.IP != "195.20.30.40" {
		t.Fatalf(
			"Egress = %+v, want IP 195.20.30.40",
			res.Egress,
		)
	}
	if res.Reachability.Status != trace.ReachabilityOK {
		t.Errorf(
			"Reachability.Status = %q, want OK",
			res.Reachability.Status,
		)
	}
}

func TestEngineRouterNATCorrelationRuleSummaryAndTieBreaker(t *testing.T) {
	t.Parallel()

	baseTime := time.Date(
		2026,
		time.December,
		13,
		10,
		0,
		0,
		0,
		time.UTC,
	)
	clk := clock.NewFake(baseTime)

	longRulePayload := strings.Join(
		[]string{
			"podkop-meta",
			"podkop-google",
			"podkop-youtube",
			"podkop-openai",
			"podkop-github",
			"podkop-discord",
			"podkop-twitter",
			"podkop-instagram",
			"podkop-netflix",
			"podkop-spotify",
			"podkop-telegram",
			"podkop-aws",
			"podkop-cloudflare",
			"podkop-extra",
		},
		",",
	)

	var pollCount atomic.Int32
	clashSrv := httptest.NewServer(
		http.HandlerFunc(
			func(
				w http.ResponseWriter,
				r *http.Request,
			) {
				if r.URL.Path != "/connections" {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				attempt := pollCount.Add(1)
				conns := []router.Connection{
					// Stale connection (older than probeStart - 2s) must be ignored.
					{
						ID: "stale-conn",
						Metadata: router.ConnectionMetadata{
							Network:         "tcp",
							Type:            "TProxy",
							SourceIP:        "192.168.2.213",
							DestinationIP:   "142.250.74.46",
							SourcePort:      "54321",
							DestinationPort: "443",
							Host:            "google.com",
							DNSMode:         "",
							ProcessPath:     "",
						},
						Upload:      0,
						Download:    0,
						Start:       baseTime.Add(-10 * time.Second),
						Chains:      []string{"STALE-out"},
						Rule:        "RuleSet",
						RulePayload: "stale-list",
					},
				}

				if attempt >= 2 {
					// Add two fresh connections behind NAT (different sourceIP 192.168.2.213).
					// One has a different sourcePort, the other matches heldConn.LocalPort() = 54321.
					conns = append(
						conns,
						router.Connection{
							ID: "other-port-conn",
							Metadata: router.ConnectionMetadata{
								Network:         "tcp",
								Type:            "TProxy",
								SourceIP:        "192.168.2.213",
								DestinationIP:   "142.250.74.46",
								SourcePort:      "60000",
								DestinationPort: "443",
								Host:            "GOOGLE.COM",
								DNSMode:         "",
								ProcessPath:     "",
							},
							Upload:      0,
							Download:    0,
							Start:       baseTime.Add(50 * time.Millisecond),
							Chains:      []string{"OTHER-out"},
							Rule:        "RuleSet",
							RulePayload: "other-list",
						},
						router.Connection{
							ID: "matched-conn",
							Metadata: router.ConnectionMetadata{
								Network:         "tcp",
								Type:            "TProxy",
								SourceIP:        "192.168.2.213",
								DestinationIP:   "142.250.74.46",
								SourcePort:      "54321",
								DestinationPort: "443",
								Host:            "GOOGLE.COM",
								DNSMode:         "",
								ProcessPath:     "",
							},
							Upload:      0,
							Download:    0,
							Start:       baseTime.Add(-1 * time.Second),
							Chains:      []string{"MAIN-out", "direct"},
							Rule:        "RuleSet",
							RulePayload: longRulePayload,
						},
					)
				}

				w.Header().Set(
					"Content-Type",
					"application/json",
				)
				_ = json.NewEncoder(w).Encode(
					router.ConnectionsResponse{
						DownloadTotal: 0,
						UploadTotal:   0,
						Connections:   conns,
					},
				)
			},
		),
	)
	defer clashSrv.Close()

	held := &fakeProbeConn{
		port:   54321,
		closed: atomic.Bool{},
	}
	hp := &fakeHostProbe{
		routeByHost: nil,
		defaultRt: host.Route{
			Interface: "en0",
			Gateway:   "192.168.2.1",
		},
		routeErr: nil,
	}
	tp := &fakeTraceProbe{
		mu:            sync.Mutex{},
		lookupIPs:     []string{"142.250.74.46"},
		lookupDur:     14 * time.Millisecond,
		lookupErr:     nil,
		openConn:      held,
		openErr:       nil,
		openCalls:     0,
		tcpDur:        10 * time.Millisecond,
		tcpErr:        nil,
		tlsDur:        18 * time.Millisecond,
		tlsErr:        nil,
		httpStatus:    http.StatusOK,
		httpDur:       20 * time.Millisecond,
		httpErr:       nil,
		boundHTTPFunc: nil,
	}

	clashClient := router.NewClient(
		clashSrv.URL,
		"",
		clashSrv.Client(),
	)

	engine := trace.NewEngine(
		trace.Dependencies{
			HostProbe: hp,
			HostSnapshot: func() host.Snapshot {
				return host.Snapshot{
					Interfaces:   nil,
					LocalVPNs:    nil,
					DefaultRoute: hp.defaultRt,
					DNSServers:   []string{"192.168.2.1"},
					UpdatedAt:    baseTime,
				}
			},
			RouterClient: clashClient,
			RouterSnapshot: func() *router.Snapshot {
				return &router.Snapshot{
					State:    router.StateOnline,
					ClashURL: clashSrv.URL,
					Outbounds: []router.Outbound{
						{
							Name:                "MAIN-out",
							Type:                "VLESS",
							Status:              router.OutboundOK,
							LatencyMs:           42,
							ConsecutiveFailures: 0,
							LastError:           "",
							LastFailure:         nil,
							LastChecked:         baseTime,
						},
					},
					LastError: "",
					UpdatedAt: baseTime,
				}
			},
			EgressResolver: nil,
			EgressSnapshot: func() *egress.Snapshot {
				return &egress.Snapshot{
					LocalVPNs: nil,
					Outbounds: map[string]egress.Info{
						"MAIN-out": {
							IP:        "185.10.20.30",
							Country:   "NL",
							City:      "Amsterdam",
							ASN:       "AS12345",
							Org:       "Example Hosting",
							Source:    "ipinfo.io",
							FetchedAt: baseTime,
						},
					},
					Endpoints: nil,
					UpdatedAt: baseTime,
				}
			},
			TraceProbe: tp,
			Clock:      clk,
		},
		trace.WithHoldTimeout(500*time.Millisecond),
		trace.WithPollInterval(10*time.Millisecond),
	)

	res, err := engine.Trace(
		context.Background(),
		"google.com",
	)
	if err != nil {
		t.Fatalf(
			"Trace error: %v",
			err,
		)
	}

	if !held.closed.Load() {
		t.Errorf("held probe connection was not closed after correlation")
	}
	if res.Router.Status != trace.RouterStatusMatched {
		t.Fatalf(
			"Router.Status = %q, want %q",
			res.Router.Status,
			trace.RouterStatusMatched,
		)
	}
	if res.Router.ConnectionID != "matched-conn" {
		t.Errorf(
			"Router.ConnectionID = %q, want %q",
			res.Router.ConnectionID,
			"matched-conn",
		)
	}
	if res.Router.Outbound != "MAIN-out" {
		t.Errorf(
			"Router.Outbound = %q, want %q",
			res.Router.Outbound,
			"MAIN-out",
		)
	}
	if res.Router.Rule != "rule_set ×14" {
		t.Errorf(
			"Router.Rule = %q, want %q",
			res.Router.Rule,
			"rule_set ×14",
		)
	}
	if !strings.Contains(
		res.Router.RawRule,
		"podkop-openai",
	) {
		t.Errorf(
			"Router.RawRule = %q, want full raw rule containing podkop-openai",
			res.Router.RawRule,
		)
	}
	if res.Egress == nil || res.Egress.IP != "185.10.20.30" {
		t.Fatalf(
			"Egress = %+v, want 185.10.20.30",
			res.Egress,
		)
	}
	if res.Reachability.Status != trace.ReachabilityOK || res.Reachability.TotalMs != 48 {
		t.Errorf(
			"Reachability = %+v, want OK with TotalMs=48",
			res.Reachability,
		)
	}
}

func TestEngineRouterDestinationIPFallbackAndOfflineDegradation(t *testing.T) {
	t.Parallel()

	baseTime := time.Date(
		2026,
		time.December,
		13,
		10,
		0,
		0,
		0,
		time.UTC,
	)
	clk := clock.NewFake(baseTime)

	// Case 1: destinationIP fallback when metadata.host is empty.
	clashSrv := httptest.NewServer(
		http.HandlerFunc(
			func(
				w http.ResponseWriter,
				_ *http.Request,
			) {
				_ = json.NewEncoder(w).Encode(
					router.ConnectionsResponse{
						DownloadTotal: 0,
						UploadTotal:   0,
						Connections: []router.Connection{
							{
								ID: "ip-fallback",
								Metadata: router.ConnectionMetadata{
									Network:         "tcp",
									Type:            "TProxy",
									SourceIP:        "192.168.2.213",
									DestinationIP:   "93.184.216.34",
									SourcePort:      "41000",
									DestinationPort: "443",
									Host:            "",
									DNSMode:         "",
									ProcessPath:     "",
								},
								Upload:      0,
								Download:    0,
								Start:       baseTime,
								Chains:      []string{"RUSSIA-out"},
								Rule:        "Match",
								RulePayload: "",
							},
						},
					},
				)
			},
		),
	)
	defer clashSrv.Close()

	hp := &fakeHostProbe{
		routeByHost: nil,
		defaultRt: host.Route{
			Interface: "en0",
			Gateway:   "192.168.2.1",
		},
		routeErr: nil,
	}
	tp := &fakeTraceProbe{
		mu:            sync.Mutex{},
		lookupIPs:     []string{"93.184.216.34"},
		lookupDur:     8 * time.Millisecond,
		lookupErr:     nil,
		openConn:      nil,
		openErr:       nil,
		openCalls:     0,
		tcpDur:        5 * time.Millisecond,
		tcpErr:        nil,
		tlsDur:        10 * time.Millisecond,
		tlsErr:        nil,
		httpStatus:    http.StatusOK,
		httpDur:       12 * time.Millisecond,
		httpErr:       nil,
		boundHTTPFunc: nil,
	}

	engine := trace.NewEngine(
		trace.Dependencies{
			HostProbe: hp,
			HostSnapshot: func() host.Snapshot {
				return host.Snapshot{
					Interfaces:   nil,
					LocalVPNs:    nil,
					DefaultRoute: hp.defaultRt,
					DNSServers:   []string{"192.168.2.1"},
					UpdatedAt:    baseTime,
				}
			},
			RouterClient: router.NewClient(
				clashSrv.URL,
				"",
				clashSrv.Client(),
			),
			RouterSnapshot: func() *router.Snapshot {
				return &router.Snapshot{
					State:     router.StateOnline,
					ClashURL:  clashSrv.URL,
					Outbounds: nil,
					LastError: "",
					UpdatedAt: baseTime,
				}
			},
			EgressResolver: nil,
			EgressSnapshot: nil,
			TraceProbe:     tp,
			Clock:          clk,
		},
		trace.WithHoldTimeout(100*time.Millisecond),
		trace.WithPollInterval(10*time.Millisecond),
	)

	res, err := engine.Trace(
		context.Background(),
		"example.com",
	)
	if err != nil {
		t.Fatalf(
			"Trace(fallback) error: %v",
			err,
		)
	}
	if res.Router.Status != trace.RouterStatusMatched || res.Router.Outbound != "RUSSIA-out" {
		t.Errorf(
			"Router = %+v, want MATCHED / RUSSIA-out",
			res.Router,
		)
	}

	// Case 2: Router OFFLINE degrades gracefully and still reports DNS, Mac, Egress, and reachability.
	ipinfoSrv := httptest.NewServer(
		http.HandlerFunc(
			func(
				w http.ResponseWriter,
				_ *http.Request,
			) {
				_, _ = w.Write([]byte(`{"ip":"203.0.113.5","country":"US","city":"New York","org":"AS64500 Example ISP"}`))
			},
		),
	)
	defer ipinfoSrv.Close()

	resolver := egress.NewResolver(
		netprobe.NewReal(),
		clk,
		egress.WithIPInfoBaseURL(ipinfoSrv.URL),
	)

	offlineEngine := trace.NewEngine(
		trace.Dependencies{
			HostProbe: hp,
			HostSnapshot: func() host.Snapshot {
				return host.Snapshot{
					Interfaces:   nil,
					LocalVPNs:    nil,
					DefaultRoute: hp.defaultRt,
					DNSServers:   []string{"8.8.8.8"},
					UpdatedAt:    baseTime,
				}
			},
			RouterClient: router.NewClient(
				clashSrv.URL,
				"",
				clashSrv.Client(),
			),
			RouterSnapshot: func() *router.Snapshot {
				return &router.Snapshot{
					State:     router.StateOffline,
					ClashURL:  clashSrv.URL,
					Outbounds: nil,
					LastError: "connection refused",
					UpdatedAt: baseTime,
				}
			},
			EgressResolver: resolver,
			EgressSnapshot: nil,
			TraceProbe:     tp,
			Clock:          clk,
		},
	)

	offRes, err := offlineEngine.Trace(
		context.Background(),
		"example.com",
	)
	if err != nil {
		t.Fatalf(
			"Trace(offline) error: %v",
			err,
		)
	}
	if offRes.Router.Status != trace.RouterStatusOffline {
		t.Errorf(
			"Router.Status = %q, want OFFLINE",
			offRes.Router.Status,
		)
	}
	if offRes.DNS.Status != trace.DNSStatusOK {
		t.Errorf(
			"DNS.Status = %q, want OK",
			offRes.DNS.Status,
		)
	}
	if offRes.Egress == nil || offRes.Egress.IP != "203.0.113.5" {
		t.Errorf(
			"Egress = %+v, want 203.0.113.5",
			offRes.Egress,
		)
	}
	if offRes.Reachability.Status != trace.ReachabilityOK {
		t.Errorf(
			"Reachability.Status = %q, want OK",
			offRes.Reachability.Status,
		)
	}
}

func TestEngineStageSpecificReachabilityFailures(t *testing.T) {
	t.Parallel()

	baseTime := time.Date(
		2026,
		time.December,
		13,
		10,
		0,
		0,
		0,
		time.UTC,
	)

	cases := []struct {
		name          string
		tcpErr        error
		tlsErr        error
		httpStatus    int
		httpErr       error
		wantStage     string
		wantTCPNil    bool
		wantTLSNil    bool
		wantHTTPNil   bool
		wantErrSubstr string
	}{
		{
			name:          "TCP connect failure stops before TLS and HTTP",
			tcpErr:        errors.New("i/o timeout"),
			tlsErr:        nil,
			httpStatus:    http.StatusOK,
			httpErr:       nil,
			wantStage:     "tcp",
			wantTCPNil:    false,
			wantTLSNil:    true,
			wantHTTPNil:   true,
			wantErrSubstr: "timeout",
		},
		{
			name:          "TLS handshake failure stops before HTTP",
			tcpErr:        nil,
			tlsErr:        errors.New("remote error: tls: handshake failure"),
			httpStatus:    http.StatusOK,
			httpErr:       nil,
			wantStage:     "tls",
			wantTCPNil:    false,
			wantTLSNil:    false,
			wantHTTPNil:   true,
			wantErrSubstr: "handshake",
		},
		{
			name:          "HTTP transport failure",
			tcpErr:        nil,
			tlsErr:        nil,
			httpStatus:    0,
			httpErr:       errors.New("EOF"),
			wantStage:     "http",
			wantTCPNil:    false,
			wantTLSNil:    false,
			wantHTTPNil:   false,
			wantErrSubstr: "EOF",
		},
		{
			name:          "HTTP 503 failure",
			tcpErr:        nil,
			tlsErr:        nil,
			httpStatus:    http.StatusServiceUnavailable,
			httpErr:       nil,
			wantStage:     "http",
			wantTCPNil:    false,
			wantTLSNil:    false,
			wantHTTPNil:   false,
			wantErrSubstr: "503",
		},
	}

	for _, tc := range cases {
		t.Run(
			tc.name,
			func(t *testing.T) {
				t.Parallel()

				clk := clock.NewFake(baseTime)
				hp := &fakeHostProbe{
					routeByHost: nil,
					defaultRt: host.Route{
						Interface: "en0",
						Gateway:   "192.168.2.1",
					},
					routeErr: nil,
				}
				tp := &fakeTraceProbe{
					mu:            sync.Mutex{},
					lookupIPs:     []string{"1.2.3.4"},
					lookupDur:     5 * time.Millisecond,
					lookupErr:     nil,
					openConn:      nil,
					openErr:       nil,
					openCalls:     0,
					tcpDur:        10 * time.Millisecond,
					tcpErr:        tc.tcpErr,
					tlsDur:        12 * time.Millisecond,
					tlsErr:        tc.tlsErr,
					httpStatus:    tc.httpStatus,
					httpDur:       15 * time.Millisecond,
					httpErr:       tc.httpErr,
					boundHTTPFunc: nil,
				}

				engine := trace.NewEngine(
					trace.Dependencies{
						HostProbe: hp,
						HostSnapshot: func() host.Snapshot {
							return host.Snapshot{
								Interfaces:   nil,
								LocalVPNs:    nil,
								DefaultRoute: hp.defaultRt,
								DNSServers:   []string{"192.168.2.1"},
								UpdatedAt:    baseTime,
							}
						},
						RouterClient:   nil,
						RouterSnapshot: nil,
						EgressResolver: nil,
						EgressSnapshot: nil,
						TraceProbe:     tp,
						Clock:          clk,
					},
				)

				res, err := engine.Trace(
					context.Background(),
					"broken.example",
				)
				if err != nil {
					t.Fatalf(
						"Trace error: %v",
						err,
					)
				}

				if res.Reachability.Status != trace.ReachabilityFail {
					t.Errorf(
						"Reachability.Status = %q, want FAIL",
						res.Reachability.Status,
					)
				}
				if res.Reachability.FailureStage != tc.wantStage {
					t.Errorf(
						"FailureStage = %q, want %q",
						res.Reachability.FailureStage,
						tc.wantStage,
					)
				}
				if (res.Reachability.TCP == nil) != tc.wantTCPNil {
					t.Errorf(
						"TCP nil = %v, want %v",
						res.Reachability.TCP == nil,
						tc.wantTCPNil,
					)
				}
				if (res.Reachability.TLS == nil) != tc.wantTLSNil {
					t.Errorf(
						"TLS nil = %v, want %v",
						res.Reachability.TLS == nil,
						tc.wantTLSNil,
					)
				}
				if (res.Reachability.HTTP == nil) != tc.wantHTTPNil {
					t.Errorf(
						"HTTP nil = %v, want %v",
						res.Reachability.HTTP == nil,
						tc.wantHTTPNil,
					)
				}
				if !strings.Contains(
					res.Reachability.Error,
					tc.wantErrSubstr,
				) {
					t.Errorf(
						"Reachability.Error = %q, want substring %q",
						res.Reachability.Error,
						tc.wantErrSubstr,
					)
				}
			},
		)
	}
}

func TestEngineMacRoutePrefersIPv4OverIPv6(t *testing.T) {
	t.Parallel()

	baseTime := time.Date(
		2026,
		time.December,
		13,
		10,
		30,
		0,
		0,
		time.UTC,
	)

	cases := []struct {
		name      string
		dnsIPs    []string
		wantIface string
	}{
		{
			name:      "prefers IPv4 when returned alongside IPv6",
			dnsIPs:    []string{"2606:2800:220:1:248:1893:25c8:1946", "93.184.216.34"},
			wantIface: "en0",
		},
		{
			name:      "falls back to IPv6 when no IPv4 is returned",
			dnsIPs:    []string{"2606:2800:220:1:248:1893:25c8:1946"},
			wantIface: "en1",
		},
	}

	for _, tc := range cases {
		t.Run(
			tc.name,
			func(t *testing.T) {
				t.Parallel()

				clk := clock.NewFake(baseTime)
				hp := &fakeHostProbe{
					routeByHost: map[string]host.Route{
						"93.184.216.34": {
							Interface: "en0",
							Gateway:   "192.168.2.1",
						},
						"2606:2800:220:1:248:1893:25c8:1946": {
							Interface: "en1",
							Gateway:   "fe80::1",
						},
					},
					defaultRt: host.Route{
						Interface: "en9",
						Gateway:   "",
					},
					routeErr: nil,
				}
				tp := &fakeTraceProbe{
					mu:            sync.Mutex{},
					lookupIPs:     tc.dnsIPs,
					lookupDur:     5 * time.Millisecond,
					lookupErr:     nil,
					openConn:      nil,
					openErr:       nil,
					openCalls:     0,
					tcpDur:        5 * time.Millisecond,
					tcpErr:        nil,
					tlsDur:        5 * time.Millisecond,
					tlsErr:        nil,
					httpStatus:    http.StatusOK,
					httpDur:       5 * time.Millisecond,
					httpErr:       nil,
					boundHTTPFunc: nil,
				}

				engine := trace.NewEngine(
					trace.Dependencies{
						HostProbe:      hp,
						HostSnapshot:   nil,
						RouterClient:   nil,
						RouterSnapshot: nil,
						EgressResolver: nil,
						EgressSnapshot: nil,
						TraceProbe:     tp,
						Clock:          clk,
					},
				)

				res, err := engine.Trace(
					context.Background(),
					"dualstack.example",
				)
				if err != nil {
					t.Fatalf(
						"Trace error: %v",
						err,
					)
				}
				if res.Mac.Interface != tc.wantIface {
					t.Errorf(
						"Mac.Interface = %q, want %q",
						res.Mac.Interface,
						tc.wantIface,
					)
				}
			},
		)
	}
}
