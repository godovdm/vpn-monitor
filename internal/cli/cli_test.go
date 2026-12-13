package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/godovdm/vpn-monitor/internal/api"
	"github.com/godovdm/vpn-monitor/internal/canary"
	"github.com/godovdm/vpn-monitor/internal/cli"
	"github.com/godovdm/vpn-monitor/internal/clock"
	"github.com/godovdm/vpn-monitor/internal/config"
	"github.com/godovdm/vpn-monitor/internal/daemon"
	"github.com/godovdm/vpn-monitor/internal/events"
	"github.com/godovdm/vpn-monitor/internal/host"
	"github.com/godovdm/vpn-monitor/internal/router"
)

type fakeHostProbe struct {
	interfaces   []host.Interface
	defaultRoute host.Route
	dnsServers   []string
	processes    []string
}

func (f *fakeHostProbe) Interfaces(_ context.Context) ([]host.Interface, error) {
	return f.interfaces, nil
}

func (f *fakeHostProbe) DefaultRoute(_ context.Context) (host.Route, error) {
	return f.defaultRoute, nil
}

func (f *fakeHostProbe) DNSServers(_ context.Context) ([]string, error) {
	return f.dnsServers, nil
}

func (f *fakeHostProbe) ProcessNames(_ context.Context) ([]string, error) {
	return f.processes, nil
}

func (f *fakeHostProbe) RouteForHost(_ context.Context, _ string) (host.Route, error) {
	return f.defaultRoute, nil
}

func newTestDaemonServer(t *testing.T) *httptest.Server {
	t.Helper()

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
	store := events.NewRingStore(50)
	probe := &fakeHostProbe{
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
				IPv4:       []string{"100.64.10.20"},
				IPv6:       nil,
				IsUp:       true,
				IsLoopback: false,
			},
		},
		defaultRoute: host.Route{
			Interface: "en0",
			Gateway:   "192.168.1.1",
		},
		dnsServers: []string{"192.168.2.1", "1.1.1.1"},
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
	t.Cleanup(srv.Close)

	return srv
}

func TestCLIStatusHumanOutput(t *testing.T) {
	t.Parallel()

	srv := newTestDaemonServer(t)

	var stdout bytes.Buffer
	var stderr bytes.Buffer

	code := cli.Run(
		context.Background(),
		[]string{"status", "--server", srv.URL},
		&stdout,
		&stderr,
	)
	if code != 0 {
		t.Fatalf(
			"Run(status) exit code = %d, stderr = %q",
			code,
			stderr.String(),
		)
	}

	out := stdout.String()
	for _, want := range []string{
		"en0",
		"192.168.1.42",
		"NetBird",
		"utun3",
		"100.64.10.20",
		"192.168.1.1",
		"192.168.2.1",
	} {
		if !strings.Contains(
			out,
			want,
		) {
			t.Errorf(
				"status output missing %q:\n%s",
				want,
				out,
			)
		}
	}

	if strings.Contains(
		out,
		"utun0",
	) {
		t.Errorf(
			"status output should hide link-local-only utun0:\n%s",
			out,
		)
	}
}

func TestCLIStatusJSONOutput(t *testing.T) {
	t.Parallel()

	srv := newTestDaemonServer(t)

	var stdout bytes.Buffer
	var stderr bytes.Buffer

	code := cli.Run(
		context.Background(),
		[]string{"status", "--json", "--server", srv.URL},
		&stdout,
		&stderr,
	)
	if code != 0 {
		t.Fatalf(
			"Run(status --json) exit code = %d, stderr = %q",
			code,
			stderr.String(),
		)
	}

	var parsed api.StatusResponse
	if err := json.Unmarshal(
		stdout.Bytes(),
		&parsed,
	); err != nil {
		t.Fatalf(
			"invalid JSON output: %v\nraw:\n%s",
			err,
			stdout.String(),
		)
	}

	if len(parsed.Host.LocalVPNs) != 1 || parsed.Host.LocalVPNs[0].Name != "NetBird" {
		t.Errorf(
			"parsed.Host.LocalVPNs = %+v, want [NetBird]",
			parsed.Host.LocalVPNs,
		)
	}
	if parsed.Host.DefaultRoute.Interface != "en0" {
		t.Errorf(
			"parsed.Host.DefaultRoute = %+v, want en0",
			parsed.Host.DefaultRoute,
		)
	}
}

func TestCLIStatusWhenDaemonStoppedReturnsHelpfulHint(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(nil)
	closedURL := srv.URL
	srv.Close()

	var stdout bytes.Buffer
	var stderr bytes.Buffer

	code := cli.Run(
		context.Background(),
		[]string{"status", "--server", closedURL},
		&stdout,
		&stderr,
	)
	if code == 0 {
		t.Fatal("expected non-zero exit code when daemon is stopped")
	}

	errOut := stderr.String()
	if !strings.Contains(
		errOut,
		"vpn-monitor serve",
	) {
		t.Errorf(
			"stderr should instruct how to start daemon ('vpn-monitor serve'), got: %q",
			errOut,
		)
	}
}

func TestCLIStatusRendersCanaryTableAndJSON(t *testing.T) {
	t.Parallel()

	okSrv := httptest.NewServer(http.HandlerFunc(func(
		w http.ResponseWriter,
		_ *http.Request,
	) {
		w.WriteHeader(http.StatusOK)
	}))
	defer okSrv.Close()

	failSrv := httptest.NewServer(http.HandlerFunc(func(
		w http.ResponseWriter,
		_ *http.Request,
	) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer failSrv.Close()

	now := time.Date(
		2026,
		time.March,
		15,
		19,
		0,
		0,
		0,
		time.UTC,
	)
	clk := clock.NewFake(now)
	store := events.NewRingStore(50)
	probe := &fakeHostProbe{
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
				IPv4:       []string{"100.64.10.20"},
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
			URL:           okSrv.URL,
			ExpectedVia:   "netbird",
			SlowThreshold: 500 * time.Millisecond,
		},
		{
			Name:          "ru-bank",
			URL:           okSrv.URL,
			ExpectedVia:   "direct",
			SlowThreshold: 500 * time.Millisecond,
		},
		{
			Name:          "broken",
			URL:           failSrv.URL,
			ExpectedVia:   "",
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

	var stdout bytes.Buffer
	var stderr bytes.Buffer

	code := cli.Run(
		context.Background(),
		[]string{"status", "--server", srv.URL},
		&stdout,
		&stderr,
	)
	if code != 0 {
		t.Fatalf(
			"Run(status) exit code = %d, stderr = %q",
			code,
			stderr.String(),
		)
	}

	out := stdout.String()
	for _, want := range []string{
		"Canaries",
		"corp",
		"OK",
		"utun3",
		"netbird",
		"ru-bank",
		"WRONG_ROUTE",
		"expected direct",
		"broken",
		"FAIL",
		"HTTP 503",
	} {
		if !strings.Contains(
			out,
			want,
		) {
			t.Errorf(
				"status output missing %q:\n%s",
				want,
				out,
			)
		}
	}

	var jsonOut bytes.Buffer
	var jsonErr bytes.Buffer
	code = cli.Run(
		context.Background(),
		[]string{"status", "--json", "--server", srv.URL},
		&jsonOut,
		&jsonErr,
	)
	if code != 0 {
		t.Fatalf(
			"Run(status --json) exit code = %d, stderr = %q",
			code,
			jsonErr.String(),
		)
	}

	var parsed api.StatusResponse
	if err := json.Unmarshal(
		jsonOut.Bytes(),
		&parsed,
	); err != nil {
		t.Fatalf(
			"invalid JSON output: %v\nraw:\n%s",
			err,
			jsonOut.String(),
		)
	}

	if len(parsed.Canaries) != 3 {
		t.Fatalf(
			"len(parsed.Canaries) = %d, want 3",
			len(parsed.Canaries),
		)
	}
	if parsed.Canaries[0].Status != canary.StatusOK ||
		parsed.Canaries[1].Status != canary.StatusWrongRoute ||
		parsed.Canaries[2].Status != canary.StatusFail {
		t.Errorf(
			"unexpected canary statuses: %+v",
			parsed.Canaries,
		)
	}
}

func TestCLIStatusRouterOnlineTableAndJSON(t *testing.T) {
	t.Parallel()

	clashSrv := httptest.NewServer(http.HandlerFunc(func(
		w http.ResponseWriter,
		r *http.Request,
	) {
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
					"US-out": map[string]any{
						"name":  "US-out",
						"type":  "VLESS",
						"alive": false,
					},
					"direct": map[string]any{
						"name": "direct",
						"type": "Direct",
					},
				},
			})
		case "/proxies/MAIN-out/delay":
			_ = json.NewEncoder(w).Encode(map[string]any{"delay": 45})
		case "/proxies/RUSSIA-out/delay":
			_ = json.NewEncoder(w).Encode(map[string]any{"delay": 650})
		case "/proxies/US-out/delay":
			w.WriteHeader(http.StatusGatewayTimeout)
			_ = json.NewEncoder(w).Encode(map[string]any{"message": "timeout"})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer clashSrv.Close()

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
	store := events.NewRingStore(50)
	probe := &fakeHostProbe{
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

	d := daemon.New(
		cfg,
		probe,
		store,
		clk,
		daemon.WithRouterHTTPClient(clashSrv.Client()),
	)
	// Two polls so US-out transitions to DEAD via anti-flapping.
	_ = d.PollOnce(context.Background())
	clk.Advance(30 * time.Second)
	_ = d.PollOnce(context.Background())

	daemonSrv := httptest.NewServer(d.Handler())
	defer daemonSrv.Close()

	var stdout bytes.Buffer
	var stderr bytes.Buffer

	code := cli.Run(
		context.Background(),
		[]string{"status", "--server", daemonSrv.URL},
		&stdout,
		&stderr,
	)
	if code != 0 {
		t.Fatalf(
			"Run(status) exit code = %d, stderr = %q",
			code,
			stderr.String(),
		)
	}

	out := stdout.String()
	for _, want := range []string{
		"ONLINE",
		"MAIN-out",
		"OK",
		"45ms",
		"RUSSIA-out",
		"SLOW",
		"650ms",
		"US-out",
		"DEAD",
		"2026-03-15T15:00:30Z",
	} {
		if !strings.Contains(
			out,
			want,
		) {
			t.Errorf(
				"status output missing %q:\n%s",
				want,
				out,
			)
		}
	}
	if strings.Contains(
		out,
		"direct",
	) {
		t.Errorf(
			"status output should exclude Direct outbound:\n%s",
			out,
		)
	}

	var jsonOut bytes.Buffer
	var jsonErr bytes.Buffer
	code = cli.Run(
		context.Background(),
		[]string{"status", "--json", "--server", daemonSrv.URL},
		&jsonOut,
		&jsonErr,
	)
	if code != 0 {
		t.Fatalf(
			"Run(status --json) exit code = %d, stderr = %q",
			code,
			jsonErr.String(),
		)
	}

	var parsed api.StatusResponse
	if err := json.Unmarshal(
		jsonOut.Bytes(),
		&parsed,
	); err != nil {
		t.Fatalf(
			"invalid JSON output: %v",
			err,
		)
	}
	if parsed.Router == nil || parsed.Router.State != router.StateOnline {
		t.Fatalf(
			"parsed.Router = %+v, want ONLINE",
			parsed.Router,
		)
	}
	if len(parsed.Router.Outbounds) != 3 {
		t.Errorf(
			"len(parsed.Router.Outbounds) = %d, want 3",
			len(parsed.Router.Outbounds),
		)
	}
}

func TestCLIStatusRouterOffline(t *testing.T) {
	t.Parallel()

	closedClash := httptest.NewServer(nil)
	closedURL := closedClash.URL
	closedClash.Close()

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
	store := events.NewRingStore(50)
	probe := &fakeHostProbe{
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
		dnsServers: []string{"1.1.1.1"},
		processes:  nil,
	}

	cfg := config.Default()
	cfg.Router.ClashURL = closedURL

	d := daemon.New(
		cfg,
		probe,
		store,
		clk,
	)
	_ = d.PollOnce(context.Background())

	daemonSrv := httptest.NewServer(d.Handler())
	defer daemonSrv.Close()

	var stdout bytes.Buffer
	var stderr bytes.Buffer

	code := cli.Run(
		context.Background(),
		[]string{"status", "--server", daemonSrv.URL},
		&stdout,
		&stderr,
	)
	if code != 0 {
		t.Fatalf(
			"Run(status) exit code = %d, stderr = %q",
			code,
			stderr.String(),
		)
	}

	out := stdout.String()
	for _, want := range []string{
		"en0",
		"192.168.1.42",
		"OFFLINE",
	} {
		if !strings.Contains(
			out,
			want,
		) {
			t.Errorf(
				"status output missing %q:\n%s",
				want,
				out,
			)
		}
	}
}
