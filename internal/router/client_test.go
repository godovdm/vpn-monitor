package router_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/godovdm/vpn-monitor/internal/router"
)

func TestClientProxiesAndAuthHeader(t *testing.T) {
	t.Parallel()

	var gotAuth string
	var gotPath string

	srv := httptest.NewServer(http.HandlerFunc(func(
		w http.ResponseWriter,
		r *http.Request,
	) {
		gotAuth = r.Header.Get("Authorization")
		gotPath = r.URL.Path

		w.Header().Set(
			"Content-Type",
			"application/json",
		)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"proxies": map[string]any{
				"MAIN-out": map[string]any{
					"name":  "MAIN-out",
					"type":  "VLESS",
					"alive": true,
				},
				"direct": map[string]any{
					"name": "direct",
					"type": "Direct",
				},
				"block": map[string]any{
					"name": "block",
					"type": "Reject",
				},
			},
		})
	}))
	defer srv.Close()

	client := router.NewClient(
		srv.URL,
		"top-secret-token",
		srv.Client(),
	)

	proxies, err := client.Proxies(context.Background())
	if err != nil {
		t.Fatalf(
			"Proxies() error: %v",
			err,
		)
	}

	if gotPath != "/proxies" {
		t.Errorf(
			"path = %q, want /proxies",
			gotPath,
		)
	}
	if gotAuth != "Bearer top-secret-token" {
		t.Errorf(
			"Authorization header = %q, want %q",
			gotAuth,
			"Bearer top-secret-token",
		)
	}
	if len(proxies) != 3 {
		t.Fatalf(
			"len(proxies) = %d, want 3",
			len(proxies),
		)
	}
	if proxies["MAIN-out"].Type != "VLESS" {
		t.Errorf(
			"MAIN-out.Type = %q, want VLESS",
			proxies["MAIN-out"].Type,
		)
	}
}

func TestClientOmitsAuthHeaderWhenSecretEmpty(t *testing.T) {
	t.Parallel()

	var hasAuthHeader bool

	srv := httptest.NewServer(http.HandlerFunc(func(
		w http.ResponseWriter,
		r *http.Request,
	) {
		_, hasAuthHeader = r.Header["Authorization"]
		w.Header().Set(
			"Content-Type",
			"application/json",
		)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"proxies": map[string]any{},
		})
	}))
	defer srv.Close()

	client := router.NewClient(
		srv.URL,
		"",
		srv.Client(),
	)

	if _, err := client.Proxies(context.Background()); err != nil {
		t.Fatalf(
			"Proxies() error: %v",
			err,
		)
	}
	if hasAuthHeader {
		t.Error("expected no Authorization header when secret is empty")
	}
}

func TestClientProxyDelaySuccessAndFailure(t *testing.T) {
	t.Parallel()

	var gotRawPath string
	var gotTimeout string
	var gotURL string

	srv := httptest.NewServer(http.HandlerFunc(func(
		w http.ResponseWriter,
		r *http.Request,
	) {
		gotRawPath = r.URL.EscapedPath()
		gotTimeout = r.URL.Query().Get("timeout")
		gotURL = r.URL.Query().Get("url")

		switch r.URL.Path {
		case "/proxies/MAIN-out/delay":
			w.Header().Set(
				"Content-Type",
				"application/json",
			)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"delay": 84,
			})
		case "/proxies/DEAD-out/delay":
			w.WriteHeader(http.StatusGatewayTimeout)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"message": "timeout",
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client := router.NewClient(
		srv.URL,
		"",
		srv.Client(),
	)

	delayMs, err := client.ProxyDelay(
		context.Background(),
		"MAIN-out",
		"http://www.gstatic.com/generate_204",
		5*time.Second,
	)
	if err != nil {
		t.Fatalf(
			"ProxyDelay(MAIN-out) error: %v",
			err,
		)
	}
	if delayMs != 84 {
		t.Errorf(
			"delayMs = %d, want 84",
			delayMs,
		)
	}
	if gotRawPath != "/proxies/MAIN-out/delay" {
		t.Errorf(
			"escaped path = %q, want /proxies/MAIN-out/delay",
			gotRawPath,
		)
	}
	if gotTimeout != "5000" {
		t.Errorf(
			"timeout query = %q, want 5000",
			gotTimeout,
		)
	}
	if gotURL != "http://www.gstatic.com/generate_204" {
		t.Errorf(
			"url query = %q, want http://www.gstatic.com/generate_204",
			gotURL,
		)
	}

	if _, err := client.ProxyDelay(
		context.Background(),
		"DEAD-out",
		"http://www.gstatic.com/generate_204",
		5*time.Second,
	); err == nil {
		t.Fatal("expected error for 504 delay response, got nil")
	}
}

func TestClientConnections(t *testing.T) {
	t.Parallel()

	startTime := time.Date(
		2026,
		time.March,
		15,
		14,
		30,
		0,
		0,
		time.UTC,
	)

	srv := httptest.NewServer(http.HandlerFunc(func(
		w http.ResponseWriter,
		r *http.Request,
	) {
		if r.URL.Path != "/connections" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set(
			"Content-Type",
			"application/json",
		)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"downloadTotal": 1024,
			"uploadTotal":   512,
			"connections": []map[string]any{
				{
					"id": "conn-1",
					"metadata": map[string]any{
						"network":         "tcp",
						"type":            "tproxy",
						"sourceIP":        "192.168.2.213",
						"destinationIP":   "142.250.74.46",
						"sourcePort":      "54321",
						"destinationPort": "443",
						"host":            "google.com",
					},
					"upload":      100,
					"download":    200,
					"start":       startTime.Format(time.RFC3339),
					"chains":      []string{"MAIN-out", "vless-nl"},
					"rule":        "rule_set=podkop_domains",
					"rulePayload": "google.com",
				},
			},
		})
	}))
	defer srv.Close()

	client := router.NewClient(
		srv.URL,
		"",
		srv.Client(),
	)

	resp, err := client.Connections(context.Background())
	if err != nil {
		t.Fatalf(
			"Connections() error: %v",
			err,
		)
	}
	if len(resp.Connections) != 1 {
		t.Fatalf(
			"len(Connections) = %d, want 1",
			len(resp.Connections),
		)
	}
	conn := resp.Connections[0]
	if conn.Metadata.Host != "google.com" {
		t.Errorf(
			"Metadata.Host = %q, want google.com",
			conn.Metadata.Host,
		)
	}
	if conn.Metadata.DestinationIP != "142.250.74.46" {
		t.Errorf(
			"Metadata.DestinationIP = %q, want 142.250.74.46",
			conn.Metadata.DestinationIP,
		)
	}
	if len(conn.Chains) != 2 || conn.Chains[0] != "MAIN-out" {
		t.Errorf(
			"Chains = %v, want [MAIN-out vless-nl]",
			conn.Chains,
		)
	}
	if !conn.Start.Equal(startTime) {
		t.Errorf(
			"Start = %v, want %v",
			conn.Start,
			startTime,
		)
	}
}
