package daemon_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/godovdm/vpn-monitor/internal/api"
	"github.com/godovdm/vpn-monitor/internal/clock"
	"github.com/godovdm/vpn-monitor/internal/config"
	"github.com/godovdm/vpn-monitor/internal/daemon"
	"github.com/godovdm/vpn-monitor/internal/events"
	"github.com/godovdm/vpn-monitor/internal/host"
	"github.com/godovdm/vpn-monitor/internal/netprobe"
	"github.com/godovdm/vpn-monitor/internal/router"
	"github.com/godovdm/vpn-monitor/internal/trace"
)

type daemonFakeProbeConn struct {
	port   int
	closed atomic.Bool
}

func (c *daemonFakeProbeConn) LocalPort() int {
	return c.port
}

func (c *daemonFakeProbeConn) Close() error {
	c.closed.Store(true)
	return nil
}

type daemonFakeTraceProbe struct {
	ips        []string
	lookupDur  time.Duration
	lookupErr  error
	tcpDur     time.Duration
	tlsDur     time.Duration
	httpStatus int
	httpDur    time.Duration
}

func (f *daemonFakeTraceProbe) LookupIP(
	_ context.Context,
	_ string,
) ([]string, time.Duration, error) {
	return f.ips, f.lookupDur, f.lookupErr
}

func (f *daemonFakeTraceProbe) OpenProbe(
	_ context.Context,
	_ string,
	_ string,
) (netprobe.ProbeConn, error) {
	return &daemonFakeProbeConn{
		port:   49152,
		closed: atomic.Bool{},
	}, nil
}

func (f *daemonFakeTraceProbe) ProbeTCP(
	_ context.Context,
	_ string,
) (time.Duration, error) {
	return f.tcpDur, nil
}

func (f *daemonFakeTraceProbe) ProbeTLS(
	_ context.Context,
	_ string,
	_ string,
) (time.Duration, error) {
	return f.tlsDur, nil
}

func (f *daemonFakeTraceProbe) ProbeHTTP(
	_ context.Context,
	_ string,
) (int, time.Duration, error) {
	return f.httpStatus, f.httpDur, nil
}

func TestDaemonCheckHTTPAPI(t *testing.T) {
	t.Parallel()

	baseTime := time.Date(
		2026,
		time.December,
		13,
		11,
		0,
		0,
		0,
		time.UTC,
	)
	clk := clock.NewFake(baseTime)

	clashSrv := httptest.NewServer(
		http.HandlerFunc(
			func(
				w http.ResponseWriter,
				r *http.Request,
			) {
				switch r.URL.Path {
				case "/proxies":
					_, _ = w.Write([]byte(`{"proxies":{"MAIN-out":{"name":"MAIN-out","type":"VLESS","alive":true}}}`))
				case "/proxies/MAIN-out/delay":
					_, _ = w.Write([]byte(`{"delay":42}`))
				case "/connections":
					_ = json.NewEncoder(w).Encode(
						router.ConnectionsResponse{
							DownloadTotal: 0,
							UploadTotal:   0,
							Connections: []router.Connection{
								{
									ID: "conn-1",
									Metadata: router.ConnectionMetadata{
										Network:         "tcp",
										Type:            "TProxy",
										SourceIP:        "192.168.2.213",
										DestinationIP:   "142.250.74.46",
										SourcePort:      "49152",
										DestinationPort: "443",
										Host:            "google.com",
										DNSMode:         "",
										ProcessPath:     "",
									},
									Upload:      0,
									Download:    0,
									Start:       baseTime,
									Chains:      []string{"MAIN-out"},
									Rule:        "RuleSet",
									RulePayload: "list1,list2,list3",
								},
							},
						},
					)
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			},
		),
	)
	defer clashSrv.Close()

	cfg := config.Default()
	cfg.Router.ClashURL = clashSrv.URL

	probe := &stubHostProbe{
		interfaces: []host.Interface{
			{
				Name:       "en0",
				IPv4:       []string{"192.168.1.50"},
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

	store := events.NewRingStore(
		50,
		events.WithClock(clk),
	)
	tp := &daemonFakeTraceProbe{
		ips:        []string{"142.250.74.46"},
		lookupDur:  12 * time.Millisecond,
		lookupErr:  nil,
		tcpDur:     8 * time.Millisecond,
		tlsDur:     14 * time.Millisecond,
		httpStatus: http.StatusOK,
		httpDur:    16 * time.Millisecond,
	}

	d := daemon.New(
		cfg,
		probe,
		store,
		clk,
		daemon.WithRouterHTTPClient(clashSrv.Client()),
		daemon.WithTraceProbe(tp),
		daemon.WithTraceOptions(
			trace.WithHoldTimeout(100*time.Millisecond),
			trace.WithPollInterval(10*time.Millisecond),
		),
	)
	if err := d.PollOnce(context.Background()); err != nil {
		t.Fatalf(
			"PollOnce error: %v",
			err,
		)
	}

	srv := httptest.NewServer(d.Handler())
	defer srv.Close()

	client := api.NewClient(
		srv.URL,
		srv.Client(),
	)

	res, err := client.Check(
		context.Background(),
		"google.com",
	)
	if err != nil {
		t.Fatalf(
			"client.Check error: %v",
			err,
		)
	}

	if res.Domain != "google.com" {
		t.Errorf(
			"Domain = %q, want google.com",
			res.Domain,
		)
	}
	if res.DNS.Status != trace.DNSStatusOK {
		t.Errorf(
			"DNS.Status = %q, want OK",
			res.DNS.Status,
		)
	}
	if res.Router.Status != trace.RouterStatusMatched || res.Router.Outbound != "MAIN-out" {
		t.Errorf(
			"Router = %+v, want MATCHED / MAIN-out",
			res.Router,
		)
	}
	if res.Router.Rule != "rule_set ×3" {
		t.Errorf(
			"Router.Rule = %q, want %q",
			res.Router.Rule,
			"rule_set ×3",
		)
	}
	if res.Reachability.Status != trace.ReachabilityOK {
		t.Errorf(
			"Reachability.Status = %q, want OK",
			res.Reachability.Status,
		)
	}

	// Empty domain returns 400.
	if _, err := client.Check(
		context.Background(),
		"   ",
	); err == nil {
		t.Fatalf("client.Check(empty) succeeded, want error")
	}

	// Malformed JSON returns 400.
	req, err := http.NewRequestWithContext(
		context.Background(),
		http.MethodPost,
		srv.URL+"/api/v1/check",
		strings.NewReader("{bad json"),
	)
	if err != nil {
		t.Fatalf(
			"NewRequest error: %v",
			err,
		)
	}
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatalf(
			"POST /api/v1/check error: %v",
			err,
		)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf(
			"malformed JSON status = %d, want 400",
			resp.StatusCode,
		)
	}
}
