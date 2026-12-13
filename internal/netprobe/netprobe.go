package netprobe

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"time"
)

const defaultDialTimeout = 5 * time.Second

// NetProbe is the narrow network-edge seam for interface-bound dialing and HTTP requests.
type NetProbe interface {
	// DialTCPBound opens a TCP connection to addr bound to iface when iface is non-empty.
	DialTCPBound(ctx context.Context, iface string, addr string) (net.Conn, error)
	// DoBoundHTTP executes req over a transport bound to iface when iface is non-empty.
	DoBoundHTTP(ctx context.Context, iface string, req *http.Request) (*http.Response, error)
}

// Option customizes a RealProbe instance.
type Option func(*RealProbe)

// WithDialTimeout sets the TCP dial timeout for RealProbe.
func WithDialTimeout(timeout time.Duration) Option {
	return func(p *RealProbe) {
		if timeout > 0 {
			p.dialTimeout = timeout
		}
	}
}

// WithProxyURL configures an optional HTTP/SOCKS5 proxy URL used for unbound HTTP requests.
func WithProxyURL(rawURL string) Option {
	return func(p *RealProbe) {
		if rawURL == "" {
			return
		}
		if parsed, err := url.Parse(rawURL); err == nil {
			p.proxyURL = parsed
		}
	}
}

// WithTLSConfig configures an optional TLS client configuration for RealProbe.
func WithTLSConfig(cfg *tls.Config) Option {
	return func(p *RealProbe) {
		if cfg != nil {
			p.tlsConfig = cfg.Clone()
		}
	}
}

// RealProbe implements NetProbe and TraceProbe using real OS sockets (with IP_BOUND_IF on macOS).
type RealProbe struct {
	dialTimeout time.Duration
	proxyURL    *url.URL
	tlsConfig   *tls.Config
}

// NewReal constructs a RealProbe with optional configuration.
func NewReal(opts ...Option) *RealProbe {
	p := &RealProbe{
		dialTimeout: defaultDialTimeout,
		proxyURL:    nil,
		tlsConfig:   nil,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(p)
		}
	}

	return p
}

// DialTCPBound opens a TCP connection to addr, binding the socket to iface when iface is non-empty.
func (p *RealProbe) DialTCPBound(
	ctx context.Context,
	iface string,
	addr string,
) (net.Conn, error) {
	var controlFn func(network string, address string, c syscallRawConn) error
	if iface != "" {
		var err error
		controlFn, err = bindInterfaceControl(iface)
		if err != nil {
			return nil, fmt.Errorf(
				"bind interface %q: %w",
				iface,
				err,
			)
		}
	}

	//nolint:exhaustruct
	dialer := &net.Dialer{
		Timeout: p.dialTimeout,
		Control: controlFn,
	}

	conn, err := dialer.DialContext(
		ctx,
		"tcp",
		addr,
	)
	if err != nil {
		return nil, fmt.Errorf(
			"dial tcp %s (iface=%q): %w",
			addr,
			iface,
			err,
		)
	}

	return conn, nil
}

// DoBoundHTTP executes req using a transport whose TCP dialer is bound to iface when non-empty.
func (p *RealProbe) DoBoundHTTP(
	ctx context.Context,
	iface string,
	req *http.Request,
) (*http.Response, error) {
	//nolint:exhaustruct
	transport := &http.Transport{
		DisableKeepAlives: true,
		TLSClientConfig:   p.cloneTLSConfig(""),
		DialContext: func(
			dialCtx context.Context,
			_ string,
			addr string,
		) (net.Conn, error) {
			return p.DialTCPBound(
				dialCtx,
				iface,
				addr,
			)
		},
	}

	if iface == "" && p.proxyURL != nil {
		transport.Proxy = http.ProxyURL(p.proxyURL)
	}

	//nolint:exhaustruct
	client := &http.Client{
		Transport: transport,
	}

	reqCopy := req.Clone(ctx)
	return client.Do(reqCopy)
}

type boundRoundTripper struct {
	probe NetProbe
	iface string
}

func (rt *boundRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	return rt.probe.DoBoundHTTP(
		req.Context(),
		rt.iface,
		req,
	)
}

// HTTPClientForInterface wraps probe as a standard *http.Client bound to iface.
func HTTPClientForInterface(
	probe NetProbe,
	iface string,
	timeout time.Duration,
) *http.Client {
	if probe == nil {
		probe = NewReal()
	}

	//nolint:exhaustruct
	return &http.Client{
		Timeout: timeout,
		Transport: &boundRoundTripper{
			probe: probe,
			iface: iface,
		},
	}
}
