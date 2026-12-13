package netprobe_test

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/godovdm/vpn-monitor/internal/netprobe"
)

func TestRealProbeDialTCPBoundAndUnbound(t *testing.T) {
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
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			_ = conn.Close()
		}
	}()

	probe := netprobe.NewReal(
		netprobe.WithDialTimeout(2 * time.Second),
	)

	// Unbound dial succeeds against local TCP listener.
	conn, err := probe.DialTCPBound(
		context.Background(),
		"",
		ln.Addr().String(),
	)
	if err != nil {
		t.Fatalf(
			"DialTCPBound(unbound) error: %v",
			err,
		)
	}
	_ = conn.Close()

	// Binding to loopback interface (lo0 on macOS) succeeds against 127.0.0.1.
	if _, ifaceErr := net.InterfaceByName("lo0"); ifaceErr == nil {
		boundConn, boundErr := probe.DialTCPBound(
			context.Background(),
			"lo0",
			ln.Addr().String(),
		)
		if boundErr != nil {
			t.Fatalf(
				"DialTCPBound(lo0) error: %v",
				boundErr,
			)
		}
		_ = boundConn.Close()
	}

	// Binding to a non-existent interface returns an error.
	_, err = probe.DialTCPBound(
		context.Background(),
		"nonexistent_iface_999",
		ln.Addr().String(),
	)
	if err == nil {
		t.Fatalf("DialTCPBound(nonexistent) succeeded, want error")
	}
}

func TestRealProbeDoBoundHTTPAndClientHelper(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(
		http.HandlerFunc(
			func(
				w http.ResponseWriter,
				_ *http.Request,
			) {
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(
					w,
					"ok-body",
				)
			},
		),
	)
	defer srv.Close()

	probe := netprobe.NewReal(
		netprobe.WithDialTimeout(2 * time.Second),
	)

	req, err := http.NewRequestWithContext(
		context.Background(),
		http.MethodGet,
		srv.URL,
		nil,
	)
	if err != nil {
		t.Fatalf(
			"NewRequestWithContext error: %v",
			err,
		)
	}

	resp, err := probe.DoBoundHTTP(
		context.Background(),
		"",
		req,
	)
	if err != nil {
		t.Fatalf(
			"DoBoundHTTP error: %v",
			err,
		)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf(
			"ReadAll error: %v",
			err,
		)
	}
	if string(body) != "ok-body" {
		t.Errorf(
			"body = %q, want %q",
			string(body),
			"ok-body",
		)
	}

	// Test HTTPClientForInterface helper.
	hc := netprobe.HTTPClientForInterface(
		probe,
		"",
		2*time.Second,
	)
	req2, err := http.NewRequestWithContext(
		context.Background(),
		http.MethodGet,
		srv.URL,
		nil,
	)
	if err != nil {
		t.Fatalf(
			"NewRequestWithContext error: %v",
			err,
		)
	}
	resp2, err := hc.Do(req2)
	if err != nil {
		t.Fatalf(
			"HTTPClientForInterface Do error: %v",
			err,
		)
	}
	defer resp2.Body.Close()

	if resp2.StatusCode != http.StatusOK {
		t.Errorf(
			"status = %d, want 200",
			resp2.StatusCode,
		)
	}
}
