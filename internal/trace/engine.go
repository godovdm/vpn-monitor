package trace

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/godovdm/vpn-monitor/internal/clock"
	"github.com/godovdm/vpn-monitor/internal/egress"
	"github.com/godovdm/vpn-monitor/internal/host"
	"github.com/godovdm/vpn-monitor/internal/netprobe"
	"github.com/godovdm/vpn-monitor/internal/router"
)

const (
	defaultHoldTimeout  = 1500 * time.Millisecond
	defaultPollInterval = 150 * time.Millisecond
	defaultProbeTimeout = 5 * time.Second
	freshnessWindow     = 2 * time.Second
	maxCompactRuleLen   = 60
)

var fakeIPPrefix = netip.MustParsePrefix("198.18.0.0/15")

var builtinStubAddrs = []netip.Addr{
	netip.MustParseAddr("0.0.0.0"),
	netip.MustParseAddr("127.0.0.1"),
	netip.MustParseAddr("::"),
}

// Dependencies wires external seams into the Domain Trace Engine.
type Dependencies struct {
	HostProbe      host.HostProbe
	HostSnapshot   func() host.Snapshot
	RouterClient   *router.Client
	RouterSnapshot func() *router.Snapshot
	EgressResolver *egress.Resolver
	EgressSnapshot func() *egress.Snapshot
	TraceProbe     netprobe.TraceProbe
	Clock          clock.Clock
}

// Option customizes a Domain Trace Engine.
type Option func(*Engine)

// WithStubIPs configures additional provider stub/sinkhole IP addresses for DNS classification.
func WithStubIPs(ips []string) Option {
	return func(e *Engine) {
		for _, raw := range ips {
			trimmed := strings.TrimSpace(raw)
			if addr, err := netip.ParseAddr(trimmed); err == nil {
				e.stubAddrs[addr.Unmap()] = struct{}{}
			}
		}
	}
}

// WithHoldTimeout sets how long the probe connection is held while polling Clash /connections.
func WithHoldTimeout(d time.Duration) Option {
	return func(e *Engine) {
		if d > 0 {
			e.holdTimeout = d
		}
	}
}

// WithPollInterval sets the Clash /connections polling cadence during correlation.
func WithPollInterval(d time.Duration) Option {
	return func(e *Engine) {
		if d > 0 {
			e.pollInterval = d
		}
	}
}

// WithProbeTimeout sets the per-stage timeout for TCP/TLS/HTTP probes.
func WithProbeTimeout(d time.Duration) Option {
	return func(e *Engine) {
		if d > 0 {
			e.probeTimeout = d
		}
	}
}

// Engine executes on-demand end-to-end Domain Trace diagnostics.
type Engine struct {
	deps         Dependencies
	stubAddrs    map[netip.Addr]struct{}
	holdTimeout  time.Duration
	pollInterval time.Duration
	probeTimeout time.Duration
}

// NewEngine constructs a Domain Trace Engine with the supplied dependencies and options.
func NewEngine(
	deps Dependencies,
	opts ...Option,
) *Engine {
	if deps.TraceProbe == nil {
		deps.TraceProbe = netprobe.NewReal()
	}
	if deps.Clock == nil {
		deps.Clock = clock.NewReal()
	}

	stubs := make(
		map[netip.Addr]struct{},
		len(builtinStubAddrs),
	)
	for _, addr := range builtinStubAddrs {
		stubs[addr] = struct{}{}
	}

	e := &Engine{
		deps:         deps,
		stubAddrs:    stubs,
		holdTimeout:  defaultHoldTimeout,
		pollInterval: defaultPollInterval,
		probeTimeout: defaultProbeTimeout,
	}

	for _, opt := range opts {
		if opt != nil {
			opt(e)
		}
	}

	return e
}

// Trace runs an end-to-end Domain Trace for rawDomain across DNS, Mac routing,
// router Clash correlation, Egress resolution, and TCP -> TLS -> HTTP reachability.
func (e *Engine) Trace(
	ctx context.Context,
	rawDomain string,
) (Result, error) {
	domain, err := normalizeDomain(rawDomain)
	if err != nil {
		return Result{}, err
	}

	var hostSnap host.Snapshot
	if e.deps.HostSnapshot != nil {
		hostSnap = e.deps.HostSnapshot()
	}

	dnsRes := e.runDNSStage(
		ctx,
		domain,
		hostSnap,
	)

	macRes := e.runMacRouteStage(
		ctx,
		domain,
		dnsRes,
		hostSnap,
	)

	routerRes := e.runRouterStage(
		ctx,
		domain,
		dnsRes,
		macRes,
	)

	egressInfo := e.runEgressStage(
		ctx,
		macRes,
		routerRes,
	)

	reachRes := e.runReachabilityStage(
		ctx,
		domain,
		dnsRes,
	)

	return Result{
		Domain:       domain,
		Timestamp:    e.deps.Clock.Now(),
		DNS:          dnsRes,
		Mac:          macRes,
		Router:       routerRes,
		Egress:       egressInfo,
		Reachability: reachRes,
	}, nil
}

func (e *Engine) runDNSStage(
	ctx context.Context,
	domain string,
	hostSnap host.Snapshot,
) DNSResult {
	server := ""
	if len(hostSnap.DNSServers) > 0 {
		server = hostSnap.DNSServers[0]
	}

	dnsCtx, cancel := context.WithTimeout(
		ctx,
		e.probeTimeout,
	)
	defer cancel()

	ips, dur, err := e.deps.TraceProbe.LookupIP(
		dnsCtx,
		domain,
	)
	latencyMs := int(dur.Milliseconds())
	if err != nil {
		return DNSResult{
			Status:    DNSStatusError,
			IPs:       nil,
			Server:    server,
			LatencyMs: latencyMs,
			Note:      "",
			Error:     err.Error(),
		}
	}

	if len(ips) == 0 {
		return DNSResult{
			Status:    DNSStatusError,
			IPs:       nil,
			Server:    server,
			LatencyMs: latencyMs,
			Note:      "",
			Error:     "no IP addresses returned",
		}
	}

	status, note := e.classifyDNSIPs(ips)
	return DNSResult{
		Status:    status,
		IPs:       ips,
		Server:    server,
		LatencyMs: latencyMs,
		Note:      note,
		Error:     "",
	}
}

func (e *Engine) classifyDNSIPs(ips []string) (DNSStatus, string) {
	hasFakeIP := false
	hasStub := false

	for _, raw := range ips {
		addr, err := netip.ParseAddr(strings.TrimSpace(raw))
		if err != nil {
			continue
		}
		unmapped := addr.Unmap()
		if fakeIPPrefix.Contains(unmapped) {
			hasFakeIP = true
		}
		if _, ok := e.stubAddrs[unmapped]; ok {
			hasStub = true
		}
	}

	if hasFakeIP {
		return DNSStatusFakeIP, "sing-box fake-ip (normal)"
	}
	if hasStub {
		return DNSStatusStub, "stub/sinkhole IP"
	}

	return DNSStatusOK, ""
}

func (e *Engine) runMacRouteStage(
	ctx context.Context,
	domain string,
	dnsRes DNSResult,
	hostSnap host.Snapshot,
) MacRouteResult {
	if e.deps.HostProbe == nil {
		return MacRouteResult{
			Interface:        hostSnap.DefaultRoute.Interface,
			Gateway:          hostSnap.DefaultRoute.Gateway,
			LocalVPN:         "",
			LocalVPNBypassed: true,
			Error:            "",
		}
	}

	target := domain
	if len(dnsRes.IPs) > 0 {
		target = dnsRes.IPs[0]
	}

	route, err := e.deps.HostProbe.RouteForHost(
		ctx,
		target,
	)
	if err != nil {
		return MacRouteResult{
			Interface:        "",
			Gateway:          "",
			LocalVPN:         "",
			LocalVPNBypassed: false,
			Error:            err.Error(),
		}
	}

	for _, vpn := range hostSnap.LocalVPNs {
		if vpn.Interface != "" && vpn.Interface == route.Interface {
			return MacRouteResult{
				Interface:        route.Interface,
				Gateway:          route.Gateway,
				LocalVPN:         vpn.Name,
				LocalVPNBypassed: false,
				Error:            "",
			}
		}
	}

	return MacRouteResult{
		Interface:        route.Interface,
		Gateway:          route.Gateway,
		LocalVPN:         "",
		LocalVPNBypassed: true,
		Error:            "",
	}
}

func (e *Engine) runRouterStage(
	ctx context.Context,
	domain string,
	dnsRes DNSResult,
	macRes MacRouteResult,
) RouterResult {
	if macRes.LocalVPN != "" {
		return RouterResult{
			Status:       RouterStatusBypassed,
			Outbound:     "",
			Chains:       nil,
			Rule:         "",
			RawRule:      "",
			BypassedBy:   macRes.LocalVPN,
			ConnectionID: "",
			Error:        "",
		}
	}

	if dnsRes.Status == DNSStatusError || dnsRes.Status == DNSStatusStub {
		return RouterResult{
			Status:       RouterStatusSkipped,
			Outbound:     "",
			Chains:       nil,
			Rule:         "",
			RawRule:      "",
			BypassedBy:   "",
			ConnectionID: "",
			Error:        "",
		}
	}

	if e.deps.RouterClient == nil {
		return RouterResult{
			Status:       RouterStatusOffline,
			Outbound:     "",
			Chains:       nil,
			Rule:         "",
			RawRule:      "",
			BypassedBy:   "",
			ConnectionID: "",
			Error:        "",
		}
	}

	var knownOutbounds map[string]struct{}
	if e.deps.RouterSnapshot != nil {
		snap := e.deps.RouterSnapshot()
		if snap == nil || snap.State != router.StateOnline {
			lastErr := ""
			if snap != nil {
				lastErr = snap.LastError
			}
			return RouterResult{
				Status:       RouterStatusOffline,
				Outbound:     "",
				Chains:       nil,
				Rule:         "",
				RawRule:      "",
				BypassedBy:   "",
				ConnectionID: "",
				Error:        lastErr,
			}
		}
		knownOutbounds = make(
			map[string]struct{},
			len(snap.Outbounds),
		)
		for _, ob := range snap.Outbounds {
			knownOutbounds[ob.Name] = struct{}{}
		}
	}

	probeStart := e.deps.Clock.Now()
	probeCtx, cancelProbe := context.WithTimeout(
		ctx,
		e.probeTimeout,
	)
	defer cancelProbe()

	targetAddr := net.JoinHostPort(
		domain,
		"443",
	)
	heldConn, _ := e.deps.TraceProbe.OpenProbe(
		probeCtx,
		targetAddr,
		domain,
	)
	localPort := 0
	if heldConn != nil {
		localPort = heldConn.LocalPort()
		defer heldConn.Close()
	}

	matched, err := e.pollForConnection(
		ctx,
		domain,
		dnsRes.IPs,
		probeStart,
		localPort,
	)
	if err != nil {
		return RouterResult{
			Status:       RouterStatusOffline,
			Outbound:     "",
			Chains:       nil,
			Rule:         "",
			RawRule:      "",
			BypassedBy:   "",
			ConnectionID: "",
			Error:        err.Error(),
		}
	}

	if matched == nil {
		return RouterResult{
			Status:       RouterStatusUnmatched,
			Outbound:     "",
			Chains:       nil,
			Rule:         "",
			RawRule:      "",
			BypassedBy:   "",
			ConnectionID: "",
			Error:        "",
		}
	}

	outbound := pickOutbound(
		matched.Chains,
		knownOutbounds,
	)
	summaryRule, rawRule := SummarizeRule(
		matched.Rule,
		matched.RulePayload,
	)

	return RouterResult{
		Status:       RouterStatusMatched,
		Outbound:     outbound,
		Chains:       slices.Clone(matched.Chains),
		Rule:         summaryRule,
		RawRule:      rawRule,
		BypassedBy:   "",
		ConnectionID: matched.ID,
		Error:        "",
	}
}

func (e *Engine) pollForConnection(
	ctx context.Context,
	domain string,
	dnsIPs []string,
	probeStart time.Time,
	localPort int,
) (*router.Connection, error) {
	deadline := time.Now().Add(e.holdTimeout)
	for {
		resp, err := e.deps.RouterClient.Connections(ctx)
		if err != nil {
			return nil, err
		}

		if conn := correlateConnection(
			resp.Connections,
			domain,
			dnsIPs,
			probeStart,
			localPort,
		); conn != nil {
			return conn, nil
		}

		remaining := time.Until(deadline)
		if remaining <= 0 {
			return nil, nil
		}

		wait := e.pollInterval
		if remaining < wait {
			wait = remaining
		}

		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
}

func correlateConnection(
	conns []router.Connection,
	domain string,
	dnsIPs []string,
	probeStart time.Time,
	localPort int,
) *router.Connection {
	freshSince := probeStart.Add(-freshnessWindow)
	portStr := ""
	if localPort > 0 {
		portStr = strconv.Itoa(localPort)
	}

	var best *router.Connection
	bestHostMatch := false
	bestPortMatch := false

	for i := range conns {
		c := &conns[i]
		if c.Start.Before(freshSince) {
			continue
		}

		hostMatch := c.Metadata.Host != "" && strings.EqualFold(
			c.Metadata.Host,
			domain,
		)
		ipMatch := c.Metadata.DestinationIP != "" && slices.Contains(
			dnsIPs,
			c.Metadata.DestinationIP,
		)
		if !hostMatch && !ipMatch {
			continue
		}

		portMatch := portStr != "" && c.Metadata.SourcePort == portStr
		if best == nil || isBetterCandidate(
			hostMatch,
			portMatch,
			c.Start,
			bestHostMatch,
			bestPortMatch,
			best.Start,
		) {
			best = c
			bestHostMatch = hostMatch
			bestPortMatch = portMatch
		}
	}

	return best
}

func isBetterCandidate(
	hostMatch bool,
	portMatch bool,
	start time.Time,
	bestHostMatch bool,
	bestPortMatch bool,
	bestStart time.Time,
) bool {
	if hostMatch != bestHostMatch {
		return hostMatch
	}
	if portMatch != bestPortMatch {
		return portMatch
	}

	return start.After(bestStart)
}

func pickOutbound(
	chains []string,
	knownOutbounds map[string]struct{},
) string {
	if len(chains) == 0 {
		return ""
	}
	if len(knownOutbounds) > 0 {
		for _, chain := range chains {
			if _, ok := knownOutbounds[chain]; ok {
				return chain
			}
		}
	}

	return chains[0]
}

// SummarizeRule returns a compact human-readable rule label alongside the full raw rule string.
func SummarizeRule(
	rule string,
	payload string,
) (string, string) {
	rule = strings.TrimSpace(rule)
	payload = strings.TrimSpace(payload)

	raw := ""
	switch {
	case rule != "" && payload != "":
		raw = fmt.Sprintf(
			"%s(%s)",
			rule,
			payload,
		)
	case rule != "":
		raw = rule
	default:
		raw = payload
	}

	if raw == "" {
		return "", ""
	}

	if strings.EqualFold(
		rule,
		"RuleSet",
	) || strings.EqualFold(
		rule,
		"rule_set",
	) {
		count := countRuleSetItems(payload)
		if count > 1 || (count == 1 && len(raw) > maxCompactRuleLen) {
			return fmt.Sprintf(
				"rule_set ×%d",
				count,
			), raw
		}
	}

	lowerRaw := strings.ToLower(raw)
	if idx := strings.Index(
		lowerRaw,
		"rule_set=",
	); idx >= 0 {
		rest := raw[idx+len("rule_set="):]
		count := countRuleSetItems(rest)
		if count > 1 || (count == 1 && len(raw) > maxCompactRuleLen) {
			return fmt.Sprintf(
				"rule_set ×%d",
				count,
			), raw
		}
	}

	if len(raw) > maxCompactRuleLen {
		return raw[:maxCompactRuleLen-3] + "...", raw
	}

	return raw, raw
}

func countRuleSetItems(raw string) int {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0
	}
	if strings.HasPrefix(
		trimmed,
		"[",
	) {
		if end := strings.Index(
			trimmed,
			"]",
		); end >= 0 {
			trimmed = trimmed[1:end]
		} else {
			trimmed = strings.TrimPrefix(
				trimmed,
				"[",
			)
		}
	}

	if strings.Contains(
		trimmed,
		",",
	) {
		parts := strings.Split(
			trimmed,
			",",
		)
		count := 0
		for _, p := range parts {
			if strings.TrimSpace(p) != "" {
				count++
			}
		}
		return count
	}

	return len(strings.Fields(trimmed))
}

func (e *Engine) runEgressStage(
	ctx context.Context,
	macRes MacRouteResult,
	routerRes RouterResult,
) *egress.Info {
	var snap *egress.Snapshot
	if e.deps.EgressSnapshot != nil {
		snap = e.deps.EgressSnapshot()
	}

	if macRes.LocalVPN != "" && macRes.Interface != "" {
		if snap != nil {
			if info, ok := snap.LocalVPNs[macRes.Interface]; ok {
				copied := info
				return &copied
			}
		}
		if e.deps.EgressResolver != nil {
			if info, err := e.deps.EgressResolver.ResolveForInterface(
				ctx,
				macRes.Interface,
			); err == nil {
				return &info
			}
		}
		return nil
	}

	if routerRes.Status == RouterStatusMatched && routerRes.Outbound != "" {
		if snap != nil {
			if info, ok := snap.Outbounds[routerRes.Outbound]; ok {
				copied := info
				return &copied
			}
		}
		if strings.EqualFold(
			routerRes.Outbound,
			"direct",
		) && e.deps.EgressResolver != nil {
			if info, err := e.deps.EgressResolver.ResolveDefault(ctx); err == nil {
				return &info
			}
		}
		return nil
	}

	if e.deps.EgressResolver != nil {
		if info, err := e.deps.EgressResolver.ResolveDefault(ctx); err == nil {
			return &info
		}
	}

	return nil
}

func (e *Engine) runReachabilityStage(
	ctx context.Context,
	domain string,
	dnsRes DNSResult,
) ReachabilityResult {
	if dnsRes.Status == DNSStatusError {
		return ReachabilityResult{
			Status:       ReachabilityFail,
			FailureStage: "dns",
			TCP:          nil,
			TLS:          nil,
			HTTP:         nil,
			TotalMs:      dnsRes.LatencyMs,
			Error:        dnsRes.Error,
		}
	}

	if dnsRes.Status == DNSStatusStub {
		return ReachabilityResult{
			Status:       ReachabilityFail,
			FailureStage: "dns",
			TCP:          nil,
			TLS:          nil,
			HTTP:         nil,
			TotalMs:      dnsRes.LatencyMs,
			Error:        "domain resolved to stub IP",
		}
	}

	addr := net.JoinHostPort(
		domain,
		"443",
	)

	tcpCtx, cancelTCP := context.WithTimeout(
		ctx,
		e.probeTimeout,
	)
	tcpDur, tcpErr := e.deps.TraceProbe.ProbeTCP(
		tcpCtx,
		addr,
	)
	cancelTCP()

	tcpMs := int(tcpDur.Milliseconds())
	if tcpErr != nil {
		return ReachabilityResult{
			Status:       ReachabilityFail,
			FailureStage: "tcp",
			TCP: &StageResult{
				OK:        false,
				LatencyMs: tcpMs,
				Status:    0,
				Error:     tcpErr.Error(),
			},
			TLS:     nil,
			HTTP:    nil,
			TotalMs: tcpMs,
			Error:   tcpErr.Error(),
		}
	}

	tcpStage := &StageResult{
		OK:        true,
		LatencyMs: tcpMs,
		Status:    0,
		Error:     "",
	}

	tlsCtx, cancelTLS := context.WithTimeout(
		ctx,
		e.probeTimeout,
	)
	tlsDur, tlsErr := e.deps.TraceProbe.ProbeTLS(
		tlsCtx,
		addr,
		domain,
	)
	cancelTLS()

	tlsMs := int(tlsDur.Milliseconds())
	if tlsErr != nil {
		return ReachabilityResult{
			Status:       ReachabilityFail,
			FailureStage: "tls",
			TCP:          tcpStage,
			TLS: &StageResult{
				OK:        false,
				LatencyMs: tlsMs,
				Status:    0,
				Error:     tlsErr.Error(),
			},
			HTTP:    nil,
			TotalMs: tcpMs + tlsMs,
			Error:   tlsErr.Error(),
		}
	}

	tlsStage := &StageResult{
		OK:        true,
		LatencyMs: tlsMs,
		Status:    0,
		Error:     "",
	}

	httpCtx, cancelHTTP := context.WithTimeout(
		ctx,
		e.probeTimeout,
	)
	statusCode, httpDur, httpErr := e.deps.TraceProbe.ProbeHTTP(
		httpCtx,
		"https://"+domain,
	)
	cancelHTTP()

	httpMs := int(httpDur.Milliseconds())
	totalMs := tcpMs + tlsMs + httpMs
	if httpErr != nil {
		return ReachabilityResult{
			Status:       ReachabilityFail,
			FailureStage: "http",
			TCP:          tcpStage,
			TLS:          tlsStage,
			HTTP: &StageResult{
				OK:        false,
				LatencyMs: httpMs,
				Status:    0,
				Error:     httpErr.Error(),
			},
			TotalMs: totalMs,
			Error:   httpErr.Error(),
		}
	}

	if statusCode >= 500 {
		errMsg := fmt.Sprintf(
			"HTTP %d",
			statusCode,
		)
		return ReachabilityResult{
			Status:       ReachabilityFail,
			FailureStage: "http",
			TCP:          tcpStage,
			TLS:          tlsStage,
			HTTP: &StageResult{
				OK:        false,
				LatencyMs: httpMs,
				Status:    statusCode,
				Error:     errMsg,
			},
			TotalMs: totalMs,
			Error:   errMsg,
		}
	}

	return ReachabilityResult{
		Status:       ReachabilityOK,
		FailureStage: "",
		TCP:          tcpStage,
		TLS:          tlsStage,
		HTTP: &StageResult{
			OK:        true,
			LatencyMs: httpMs,
			Status:    statusCode,
			Error:     "",
		},
		TotalMs: totalMs,
		Error:   "",
	}
}

func normalizeDomain(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("domain is required")
	}

	if strings.Contains(
		trimmed,
		"://",
	) {
		parsed, err := url.Parse(trimmed)
		if err != nil {
			return "", fmt.Errorf(
				"invalid domain %q: %w",
				raw,
				err,
			)
		}
		trimmed = parsed.Hostname()
	} else {
		if slash := strings.Index(
			trimmed,
			"/",
		); slash >= 0 {
			trimmed = trimmed[:slash]
		}
		if hostPart, _, err := net.SplitHostPort(trimmed); err == nil {
			trimmed = hostPart
		}
	}

	trimmed = strings.TrimSuffix(
		strings.ToLower(strings.TrimSpace(trimmed)),
		".",
	)
	if trimmed == "" {
		return "", errors.New("domain is required")
	}

	return trimmed, nil
}
