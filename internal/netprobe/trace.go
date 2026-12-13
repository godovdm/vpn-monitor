package netprobe

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"
)

// ProbeConn represents an open probe connection held briefly for Clash /connections correlation.
type ProbeConn interface {
	LocalPort() int
	Close() error
}

// TraceProbe is the narrow network-edge seam for Domain Trace DNS, held probes,
// and stage-specific TCP -> TLS -> HTTP reachability checks.
type TraceProbe interface {
	LookupIP(ctx context.Context, host string) ([]string, time.Duration, error)
	OpenProbe(ctx context.Context, addr string, serverName string) (ProbeConn, error)
	ProbeTCP(ctx context.Context, addr string) (time.Duration, error)
	ProbeTLS(ctx context.Context, addr string, serverName string) (time.Duration, error)
	ProbeHTTP(ctx context.Context, targetURL string) (int, time.Duration, error)
}

type realProbeConn struct {
	conn net.Conn
}

func (c *realProbeConn) LocalPort() int {
	if c.conn == nil {
		return 0
	}
	tcpAddr, ok := c.conn.LocalAddr().(*net.TCPAddr)
	if !ok {
		return 0
	}

	return tcpAddr.Port
}

func (c *realProbeConn) Close() error {
	if c.conn == nil {
		return nil
	}

	return c.conn.Close()
}

// LookupIP resolves host via the system resolver and measures resolution latency.
func (p *RealProbe) LookupIP(
	ctx context.Context,
	host string,
) ([]string, time.Duration, error) {
	start := time.Now()
	ips, err := net.DefaultResolver.LookupHost(
		ctx,
		host,
	)
	elapsed := time.Since(start)
	if err != nil {
		return nil, elapsed, fmt.Errorf(
			"lookup %q: %w",
			host,
			err,
		)
	}

	return ips, elapsed, nil
}

// OpenProbe opens a TCP (and optional TLS when serverName is non-empty) connection to addr
// and keeps it open until the caller closes the returned ProbeConn.
func (p *RealProbe) OpenProbe(
	ctx context.Context,
	addr string,
	serverName string,
) (ProbeConn, error) {
	conn, err := p.DialTCPBound(
		ctx,
		"",
		addr,
	)
	if err != nil {
		return nil, err
	}

	if serverName == "" {
		return &realProbeConn{
			conn: conn,
		}, nil
	}

	tlsConn := tls.Client(
		conn,
		p.cloneTLSConfig(serverName),
	)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf(
			"tls handshake %s: %w",
			addr,
			err,
		)
	}

	return &realProbeConn{
		conn: tlsConn,
	}, nil
}

// ProbeTCP verifies TCP connect reachability to addr and returns the connect latency.
func (p *RealProbe) ProbeTCP(
	ctx context.Context,
	addr string,
) (time.Duration, error) {
	start := time.Now()
	conn, err := p.DialTCPBound(
		ctx,
		"",
		addr,
	)
	elapsed := time.Since(start)
	if err != nil {
		return elapsed, err
	}
	_ = conn.Close()

	return elapsed, nil
}

// ProbeTLS verifies TCP + TLS handshake reachability to addr and returns the TLS handshake latency.
func (p *RealProbe) ProbeTLS(
	ctx context.Context,
	addr string,
	serverName string,
) (time.Duration, error) {
	conn, err := p.DialTCPBound(
		ctx,
		"",
		addr,
	)
	if err != nil {
		return 0, err
	}
	defer conn.Close()

	tlsConn := tls.Client(
		conn,
		p.cloneTLSConfig(serverName),
	)
	start := time.Now()
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return time.Since(start), fmt.Errorf(
			"tls handshake %s: %w",
			addr,
			err,
		)
	}

	return time.Since(start), nil
}

// ProbeHTTP performs an HTTP HEAD request (falling back to GET on 405 Method Not Allowed)
// and returns the HTTP status code and request latency.
func (p *RealProbe) ProbeHTTP(
	ctx context.Context,
	targetURL string,
) (int, time.Duration, error) {
	statusCode, elapsed, err := p.doHTTPProbe(
		ctx,
		http.MethodHead,
		targetURL,
	)
	if err == nil && statusCode == http.StatusMethodNotAllowed {
		return p.doHTTPProbe(
			ctx,
			http.MethodGet,
			targetURL,
		)
	}

	return statusCode, elapsed, err
}

func (p *RealProbe) doHTTPProbe(
	ctx context.Context,
	method string,
	targetURL string,
) (int, time.Duration, error) {
	req, err := http.NewRequestWithContext(
		ctx,
		method,
		targetURL,
		nil,
	)
	if err != nil {
		return 0, 0, fmt.Errorf(
			"build http probe %s: %w",
			targetURL,
			err,
		)
	}

	start := time.Now()
	resp, err := p.DoBoundHTTP(
		ctx,
		"",
		req,
	)
	elapsed := time.Since(start)
	if err != nil {
		return 0, elapsed, fmt.Errorf(
			"http probe %s: %w",
			targetURL,
			err,
		)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(
		io.Discard,
		io.LimitReader(
			resp.Body,
			4096,
		),
	)

	return resp.StatusCode, elapsed, nil
}

func (p *RealProbe) cloneTLSConfig(serverName string) *tls.Config {
	var cfg *tls.Config
	if p.tlsConfig != nil {
		cfg = p.tlsConfig.Clone()
	} else if serverName != "" {
		//nolint:exhaustruct
		cfg = &tls.Config{}
	}
	if cfg != nil && serverName != "" && cfg.ServerName == "" {
		cfg.ServerName = serverName
	}

	return cfg
}
