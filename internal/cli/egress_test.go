package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/godovdm/vpn-monitor/internal/api"
	"github.com/godovdm/vpn-monitor/internal/cli"
	"github.com/godovdm/vpn-monitor/internal/clock"
	"github.com/godovdm/vpn-monitor/internal/config"
	"github.com/godovdm/vpn-monitor/internal/daemon"
	"github.com/godovdm/vpn-monitor/internal/egress"
	"github.com/godovdm/vpn-monitor/internal/events"
	"github.com/godovdm/vpn-monitor/internal/host"
	"github.com/godovdm/vpn-monitor/internal/router"
)

type cliFakeNetProbe struct {
	httpClient *http.Client
	dialFn     func(ctx context.Context, iface string, addr string) (net.Conn, error)
}

func (f *cliFakeNetProbe) DialTCPBound(
	ctx context.Context,
	iface string,
	addr string,
) (net.Conn, error) {
	if f.dialFn != nil {
		return f.dialFn(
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

func (f *cliFakeNetProbe) DoBoundHTTP(
	ctx context.Context,
	_ string,
	req *http.Request,
) (*http.Response, error) {
	hc := f.httpClient
	if hc == nil {
		hc = http.DefaultClient
	}
	return hc.Do(req.Clone(ctx))
}

func TestCLIStatusRendersEgressAndOutboundEndpointReachability(t *testing.T) {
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

	clashSrv := httptest.NewServer(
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
				case "/proxies":
					_ = json.NewEncoder(w).Encode(map[string]any{
						"proxies": map[string]router.Proxy{
							"MAIN-out": {
								Name:  "MAIN-out",
								Type:  "VLESS",
								Now:   "",
								All:   nil,
								Alive: true,
							},
							"US-out": {
								Name:  "US-out",
								Type:  "VLESS",
								Now:   "",
								All:   nil,
								Alive: false,
							},
						},
					})
				case "/proxies/MAIN-out/delay":
					_ = json.NewEncoder(w).Encode(map[string]int{"delay": 48})
				case "/proxies/US-out/delay":
					w.WriteHeader(http.StatusGatewayTimeout)
				case "/connections":
					_ = json.NewEncoder(w).Encode(router.ConnectionsResponse{
						DownloadTotal: 0,
						UploadTotal:   0,
						Connections:   nil,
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
	defer clashSrv.Close()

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
	store := events.NewRingStore(
		50,
		events.WithClock(clk),
	)

	hProbe := &fakeHostProbe{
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

	nProbe := &cliFakeNetProbe{
		httpClient: ipinfoSrv.Client(),
		dialFn: func(
			ctx context.Context,
			_ string,
			addr string,
		) (net.Conn, error) {
			if addr == "185.220.101.1:443" {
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

	cfg := config.Default()
	cfg.Router.ClashURL = clashSrv.URL
	cfg.Router.Endpoints = map[string]string{
		"MAIN-out": "185.220.101.1:443",
		"US-out":   "203.0.113.55:443",
	}

	d := daemon.New(
		cfg,
		hProbe,
		store,
		clk,
		daemon.WithRouterHTTPClient(clashSrv.Client()),
		daemon.WithNetProbe(nProbe),
		daemon.WithEgressResolverOptions(
			egress.WithIPInfoBaseURL(ipinfoSrv.URL),
		),
	)
	if err := d.PollOnce(context.Background()); err != nil {
		t.Fatalf(
			"PollOnce error: %v",
			err,
		)
	}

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
		"198.51.100.7",
		"DE, Frankfurt · AS64501",
		"MAIN-out",
		"48ms",
		"TCP OK",
		"185.220.101.1 (NL, Amsterdam · AS12345)",
		"US-out",
		"UNREACHABLE",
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
	if parsed.Egress == nil {
		t.Fatalf("parsed.Egress = nil, want non-nil")
	}
	if parsed.Egress.Endpoints["MAIN-out"].Status != egress.EndpointOK {
		t.Errorf(
			"JSON MAIN-out endpoint = %+v, want OK",
			parsed.Egress.Endpoints["MAIN-out"],
		)
	}
	if parsed.Egress.Endpoints["US-out"].Status != egress.EndpointUnreachable {
		t.Errorf(
			"JSON US-out endpoint = %+v, want UNREACHABLE",
			parsed.Egress.Endpoints["US-out"],
		)
	}
}
