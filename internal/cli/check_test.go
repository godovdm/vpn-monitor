package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/godovdm/vpn-monitor/internal/cli"
	"github.com/godovdm/vpn-monitor/internal/clock"
	"github.com/godovdm/vpn-monitor/internal/config"
	"github.com/godovdm/vpn-monitor/internal/daemon"
	"github.com/godovdm/vpn-monitor/internal/egress"
	"github.com/godovdm/vpn-monitor/internal/events"
	"github.com/godovdm/vpn-monitor/internal/host"
	"github.com/godovdm/vpn-monitor/internal/netprobe"
	"github.com/godovdm/vpn-monitor/internal/router"
	"github.com/godovdm/vpn-monitor/internal/trace"
)

type cliFakeProbeConn struct {
	port   int
	closed atomic.Bool
}

func (c *cliFakeProbeConn) LocalPort() int {
	return c.port
}

func (c *cliFakeProbeConn) Close() error {
	c.closed.Store(true)
	return nil
}

type cliFakeTraceProbe struct {
	ips        []string
	lookupDur  time.Duration
	lookupErr  error
	tcpDur     time.Duration
	tcpErr     error
	tlsDur     time.Duration
	tlsErr     error
	httpStatus int
	httpDur    time.Duration
	httpErr    error
}

func (f *cliFakeTraceProbe) LookupIP(
	_ context.Context,
	_ string,
) ([]string, time.Duration, error) {
	return f.ips, f.lookupDur, f.lookupErr
}

func (f *cliFakeTraceProbe) OpenProbe(
	_ context.Context,
	_ string,
	_ string,
) (netprobe.ProbeConn, error) {
	return &cliFakeProbeConn{
		port:   51234,
		closed: atomic.Bool{},
	}, nil
}

func (f *cliFakeTraceProbe) ProbeTCP(
	_ context.Context,
	_ string,
) (time.Duration, error) {
	return f.tcpDur, f.tcpErr
}

func (f *cliFakeTraceProbe) ProbeTLS(
	_ context.Context,
	_ string,
	_ string,
) (time.Duration, error) {
	return f.tlsDur, f.tlsErr
}

func (f *cliFakeTraceProbe) ProbeHTTP(
	_ context.Context,
	_ string,
) (int, time.Duration, error) {
	return f.httpStatus, f.httpDur, f.httpErr
}

func TestCLICheckHumanVerboseAndJSON(t *testing.T) {
	t.Parallel()

	baseTime := time.Date(
		2026,
		time.December,
		13,
		12,
		0,
		0,
		0,
		time.UTC,
	)
	clk := clock.NewFake(baseTime)

	longRulePayload := strings.Join(
		[]string{
			"podkop-1",
			"podkop-2",
			"podkop-3",
			"podkop-4",
			"podkop-5",
			"podkop-6",
			"podkop-7",
			"podkop-8",
			"podkop-9",
			"podkop-10",
			"podkop-11",
			"podkop-12",
			"podkop-13",
			"podkop-openai",
		},
		",",
	)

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
					_, _ = w.Write([]byte(`{"delay":35}`))
				case "/connections":
					_ = json.NewEncoder(w).Encode(
						router.ConnectionsResponse{
							DownloadTotal: 0,
							UploadTotal:   0,
							Connections: []router.Connection{
								{
									ID: "conn-cli-1",
									Metadata: router.ConnectionMetadata{
										Network:         "tcp",
										Type:            "TProxy",
										SourceIP:        "192.168.2.213",
										DestinationIP:   "142.250.74.46",
										SourcePort:      "51234",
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
									RulePayload: longRulePayload,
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

	ipinfoSrv := httptest.NewServer(
		http.HandlerFunc(
			func(
				w http.ResponseWriter,
				_ *http.Request,
			) {
				_, _ = w.Write([]byte(`{"ip":"185.10.20.30","country":"NL","city":"Amsterdam","org":"AS12345 Example"}`))
			},
		),
	)
	defer ipinfoSrv.Close()

	cfg := config.Default()
	cfg.Router.ClashURL = clashSrv.URL
	cfg.Router.Endpoints = map[string]string{
		"MAIN-out": "185.10.20.30:443",
	}

	probe := &fakeHostProbe{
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

	tp := &cliFakeTraceProbe{
		ips:        []string{"142.250.74.46"},
		lookupDur:  14 * time.Millisecond,
		lookupErr:  nil,
		tcpDur:     10 * time.Millisecond,
		tcpErr:     nil,
		tlsDur:     18 * time.Millisecond,
		tlsErr:     nil,
		httpStatus: http.StatusOK,
		httpDur:    20 * time.Millisecond,
		httpErr:    nil,
	}

	store := events.NewRingStore(
		50,
		events.WithClock(clk),
	)
	d := daemon.New(
		cfg,
		probe,
		store,
		clk,
		daemon.WithRouterHTTPClient(clashSrv.Client()),
		daemon.WithEgressResolverOptions(
			egress.WithIPInfoBaseURL(ipinfoSrv.URL),
		),
		daemon.WithEgressMonitorOptions(
			egress.WithPhysicalInterface(""),
		),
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

	// 1. Default human-readable output (flags after positional domain arg).
	var stdout, stderr bytes.Buffer
	code := cli.Run(
		context.Background(),
		[]string{"check", "google.com", "--server", srv.URL},
		&stdout,
		&stderr,
	)
	if code != 0 {
		t.Fatalf(
			"Run(check) exit code = %d, stderr = %q",
			code,
			stderr.String(),
		)
	}
	out := stdout.String()
	for _, want := range []string{
		"Domain:",
		"google.com",
		"142.250.74.46 [OK]",
		"via 192.168.2.1, 14ms",
		"en0",
		"192.168.2.1",
		"Local VPN bypassed",
		"podkop [rule_set ×14]",
		"Outbound [MAIN-out]",
		"185.10.20.30 (NL, Amsterdam · AS12345)",
		"TCP/TLS/HTTP OK (48ms)",
	} {
		if !strings.Contains(
			out,
			want,
		) {
			t.Errorf(
				"default check output missing %q:\n%s",
				want,
				out,
			)
		}
	}
	if strings.Contains(
		out,
		"podkop-openai",
	) {
		t.Errorf(
			"default check output should NOT contain raw rule payload:\n%s",
			out,
		)
	}

	// 2. Verbose output (-v) reveals full raw rule and stage breakdown.
	stdout.Reset()
	stderr.Reset()
	code = cli.Run(
		context.Background(),
		[]string{"check", "google.com", "-v", "--server", srv.URL},
		&stdout,
		&stderr,
	)
	if code != 0 {
		t.Fatalf(
			"Run(check -v) exit code = %d, stderr = %q",
			code,
			stderr.String(),
		)
	}
	verboseOut := stdout.String()
	if !strings.Contains(
		verboseOut,
		"podkop-openai",
	) {
		t.Errorf(
			"verbose check output missing full raw rule:\n%s",
			verboseOut,
		)
	}
	if !strings.Contains(
		verboseOut,
		"HTTP 200",
	) {
		t.Errorf(
			"verbose check output missing stage details:\n%s",
			verboseOut,
		)
	}

	// 3. JSON output (--json) decodes cleanly with full RawRule.
	stdout.Reset()
	stderr.Reset()
	code = cli.Run(
		context.Background(),
		[]string{"check", "google.com", "--json", "--server", srv.URL},
		&stdout,
		&stderr,
	)
	if code != 0 {
		t.Fatalf(
			"Run(check --json) exit code = %d, stderr = %q",
			code,
			stderr.String(),
		)
	}

	var decoded trace.Result
	if err := json.Unmarshal(
		stdout.Bytes(),
		&decoded,
	); err != nil {
		t.Fatalf(
			"decode check --json error: %v\nraw:\n%s",
			err,
			stdout.String(),
		)
	}
	if decoded.Router.Rule != "rule_set ×14" || !strings.Contains(
		decoded.Router.RawRule,
		"podkop-openai",
	) {
		t.Errorf(
			"JSON Router = %+v, want Rule=rule_set ×14 and RawRule containing podkop-openai",
			decoded.Router,
		)
	}
}

func TestCLICheckLocalVPNBypassOfflineFailureAndUsageErrors(t *testing.T) {
	t.Parallel()

	baseTime := time.Date(
		2026,
		time.December,
		13,
		12,
		0,
		0,
		0,
		time.UTC,
	)
	clk := clock.NewFake(baseTime)

	// Missing domain exits with code 2.
	var stdout, stderr bytes.Buffer
	code := cli.Run(
		context.Background(),
		[]string{"check"},
		&stdout,
		&stderr,
	)
	if code != 2 {
		t.Errorf(
			"Run(check) without domain exit code = %d, want 2",
			code,
		)
	}

	// Stopped daemon exits 1 with hint.
	stdout.Reset()
	stderr.Reset()
	code = cli.Run(
		context.Background(),
		[]string{"check", "google.com", "--server", "http://127.0.0.1:1"},
		&stdout,
		&stderr,
	)
	if code != 1 || !strings.Contains(
		stderr.String(),
		"vpn-monitor serve",
	) {
		t.Errorf(
			"Run(check) with stopped daemon: code=%d stderr=%q",
			code,
			stderr.String(),
		)
	}

	// Local VPN bypass + TLS failure.
	cfg := config.Default()
	cfg.Router.ClashURL = ""
	probe := &fakeHostProbe{
		interfaces: []host.Interface{
			{
				Name:       "utun3",
				IPv4:       []string{"100.64.0.10"},
				IPv6:       nil,
				IsUp:       true,
				IsLoopback: false,
			},
		},
		defaultRoute: host.Route{
			Interface: "utun3",
			Gateway:   "",
		},
		dnsServers: []string{"100.64.0.1"},
		processes:  []string{"netbird"},
	}
	tp := &cliFakeTraceProbe{
		ips:        []string{"100.80.1.5"},
		lookupDur:  5 * time.Millisecond,
		lookupErr:  nil,
		tcpDur:     10 * time.Millisecond,
		tcpErr:     nil,
		tlsDur:     15 * time.Millisecond,
		tlsErr:     errors.New("tls: handshake failure"),
		httpStatus: 0,
		httpDur:    0,
		httpErr:    nil,
	}

	d := daemon.New(
		cfg,
		probe,
		events.NewRingStore(
			10,
			events.WithClock(clk),
		),
		clk,
		daemon.WithTraceProbe(tp),
	)
	if err := d.PollOnce(context.Background()); err != nil {
		t.Fatalf(
			"PollOnce error: %v",
			err,
		)
	}

	srv := httptest.NewServer(d.Handler())
	defer srv.Close()

	stdout.Reset()
	stderr.Reset()
	code = cli.Run(
		context.Background(),
		[]string{"check", "corp.internal", "--server", srv.URL},
		&stdout,
		&stderr,
	)
	if code != 0 {
		t.Fatalf(
			"Run(check corp.internal) exit code = %d, stderr = %q",
			code,
			stderr.String(),
		)
	}

	out := stdout.String()
	for _, want := range []string{
		"Router:   bypassed (via NetBird)",
		"FAIL at tls",
		"handshake failure",
	} {
		if !strings.Contains(
			out,
			want,
		) {
			t.Errorf(
				"bypass/tls-fail output missing %q:\n%s",
				want,
				out,
			)
		}
	}
}
