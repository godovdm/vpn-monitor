package netprobe_test

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/godovdm/vpn-monitor/internal/netprobe"
)

func TestRealProbeImplementsTraceProbe(t *testing.T) {
	t.Parallel()

	var _ netprobe.TraceProbe = netprobe.NewReal()

	// 1. LookupIP resolves localhost.
	probe := netprobe.NewReal(
		netprobe.WithDialTimeout(2 * time.Second),
	)
	ips, dur, err := probe.LookupIP(
		context.Background(),
		"localhost",
	)
	if err != nil {
		t.Fatalf(
			"LookupIP(localhost) error: %v",
			err,
		)
	}
	if len(ips) == 0 {
		t.Fatalf("LookupIP(localhost) returned no IPs")
	}
	if dur < 0 {
		t.Errorf(
			"LookupIP duration = %v, want >= 0",
			dur,
		)
	}

	// 2. OpenProbe holds TCP connection with a valid local port, and ProbeTCP succeeds.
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
			go func(c net.Conn) {
				buf := make(
					[]byte,
					16,
				)
				_, _ = c.Read(buf)
				_ = c.Close()
			}(conn)
		}
	}()

	held, err := probe.OpenProbe(
		context.Background(),
		ln.Addr().String(),
		"",
	)
	if err != nil {
		t.Fatalf(
			"OpenProbe(plain TCP) error: %v",
			err,
		)
	}
	if held.LocalPort() <= 0 {
		t.Errorf(
			"held.LocalPort() = %d, want > 0",
			held.LocalPort(),
		)
	}
	if err := held.Close(); err != nil {
		t.Errorf(
			"held.Close() error: %v",
			err,
		)
	}

	tcpDur, err := probe.ProbeTCP(
		context.Background(),
		ln.Addr().String(),
	)
	if err != nil {
		t.Fatalf(
			"ProbeTCP error: %v",
			err,
		)
	}
	if tcpDur < 0 {
		t.Errorf(
			"ProbeTCP duration = %v, want >= 0",
			tcpDur,
		)
	}

	// 3. ProbeTLS succeeds against httptest.NewTLSServer when configured with its RootCAs.
	tlsSrv := httptest.NewTLSServer(
		http.HandlerFunc(
			func(
				w http.ResponseWriter,
				r *http.Request,
			) {
				if r.Method == http.MethodHead {
					w.WriteHeader(http.StatusMethodNotAllowed)
					return
				}
				w.WriteHeader(http.StatusOK)
			},
		),
	)
	defer tlsSrv.Close()

	tlsTransport, ok := tlsSrv.Client().Transport.(*http.Transport)
	if !ok || tlsTransport.TLSClientConfig == nil {
		t.Fatalf("expected httptest TLS server transport with TLSClientConfig")
	}

	tlsProbe := netprobe.NewReal(
		netprobe.WithDialTimeout(2*time.Second),
		netprobe.WithTLSConfig(tlsTransport.TLSClientConfig.Clone()),
	)

	tlsAddr := tlsSrv.Listener.Addr().String()
	tlsHeld, err := tlsProbe.OpenProbe(
		context.Background(),
		tlsAddr,
		"example.com",
	)
	if err != nil {
		t.Fatalf(
			"OpenProbe(TLS) error: %v",
			err,
		)
	}
	if tlsHeld.LocalPort() <= 0 {
		t.Errorf(
			"tlsHeld.LocalPort() = %d, want > 0",
			tlsHeld.LocalPort(),
		)
	}
	_ = tlsHeld.Close()

	tlsDur, err := tlsProbe.ProbeTLS(
		context.Background(),
		tlsAddr,
		"example.com",
	)
	if err != nil {
		t.Fatalf(
			"ProbeTLS error: %v",
			err,
		)
	}
	if tlsDur < 0 {
		t.Errorf(
			"ProbeTLS duration = %v, want >= 0",
			tlsDur,
		)
	}

	// 4. ProbeHTTP performs HEAD with GET fallback on 405.
	statusCode, httpDur, err := tlsProbe.ProbeHTTP(
		context.Background(),
		tlsSrv.URL,
	)
	if err != nil {
		t.Fatalf(
			"ProbeHTTP error: %v",
			err,
		)
	}
	if statusCode != http.StatusOK {
		t.Errorf(
			"ProbeHTTP status = %d, want 200",
			statusCode,
		)
	}
	if httpDur < 0 {
		t.Errorf(
			"ProbeHTTP duration = %v, want >= 0",
			httpDur,
		)
	}
}
