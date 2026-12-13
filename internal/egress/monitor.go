package egress

import (
	"context"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/godovdm/vpn-monitor/internal/clock"
	"github.com/godovdm/vpn-monitor/internal/events"
	"github.com/godovdm/vpn-monitor/internal/host"
	"github.com/godovdm/vpn-monitor/internal/netprobe"
	"github.com/godovdm/vpn-monitor/internal/router"
)

const (
	defaultPhysicalInterface   = "en0"
	defaultEndpointTimeout     = 5 * time.Second
	attributionConnPollCadence = 25 * time.Millisecond
)

// MonitorOption customizes an Egress Monitor instance.
type MonitorOption func(*Monitor)

// WithPhysicalInterface sets the physical Mac interface used for direct Outbound Endpoint TCP probes (default "en0").
func WithPhysicalInterface(iface string) MonitorOption {
	return func(m *Monitor) {
		if iface != "" {
			m.physicalIface = iface
		}
	}
}

// WithEndpointTimeout sets the TCP dial timeout for Outbound Endpoint reachability checks.
func WithEndpointTimeout(timeout time.Duration) MonitorOption {
	return func(m *Monitor) {
		if timeout > 0 {
			m.endpointTimeout = timeout
		}
	}
}

// WithLookupIP overrides DNS resolution used when an Outbound Endpoint is configured with a hostname.
func WithLookupIP(fn func(ctx context.Context, host string) ([]string, error)) MonitorOption {
	return func(m *Monitor) {
		if fn != nil {
			m.lookupIP = fn
		}
	}
}

type endpointState struct {
	initialized bool
	status      EndpointReachability
	downSince   time.Time
}

// Monitor periodically resolves Local VPN and router Outbound Egress and probes configured Outbound Endpoints via TCP.
type Monitor struct {
	resolver        *Resolver
	probe           netprobe.NetProbe
	endpoints       map[string]string
	localVPNs       func() []host.LocalVPN
	routerClient    *router.Client
	routerSnapshot  func() *router.Snapshot
	store           events.Store
	clock           clock.Clock
	physicalIface   string
	endpointTimeout time.Duration
	lookupIP        func(ctx context.Context, host string) ([]string, error)

	mu                 sync.RWMutex
	states             map[string]endpointState
	snapshot           Snapshot
	attributedOutbound string
	attributedInfo     Info
	attributedGen      uint64
}

// NewMonitor constructs an Egress and Outbound Endpoint Monitor.
func NewMonitor(
	resolver *Resolver,
	probe netprobe.NetProbe,
	endpoints map[string]string,
	localVPNs func() []host.LocalVPN,
	routerClient *router.Client,
	routerSnapshot func() *router.Snapshot,
	store events.Store,
	clk clock.Clock,
	opts ...MonitorOption,
) *Monitor {
	if probe == nil {
		probe = netprobe.NewReal()
	}
	if clk == nil {
		clk = clock.NewReal()
	}
	if resolver == nil {
		resolver = NewResolver(
			probe,
			clk,
		)
	}

	epCopy := maps.Clone(endpoints)
	if epCopy == nil {
		epCopy = map[string]string{}
	}

	m := &Monitor{
		resolver:        resolver,
		probe:           probe,
		endpoints:       epCopy,
		localVPNs:       localVPNs,
		routerClient:    routerClient,
		routerSnapshot:  routerSnapshot,
		store:           store,
		clock:           clk,
		physicalIface:   defaultPhysicalInterface,
		endpointTimeout: defaultEndpointTimeout,
		lookupIP:        net.DefaultResolver.LookupHost,
		mu:              sync.RWMutex{},
		states:          map[string]endpointState{},
		snapshot: Snapshot{
			LocalVPNs: nil,
			Outbounds: nil,
			Endpoints: nil,
			UpdatedAt: time.Time{},
		},
		attributedOutbound: "",
		attributedInfo: Info{
			IP:        "",
			Country:   "",
			City:      "",
			ASN:       "",
			Org:       "",
			Source:    "",
			FetchedAt: time.Time{},
		},
		attributedGen: 0,
	}

	for _, opt := range opts {
		if opt != nil {
			opt(m)
		}
	}

	return m
}

// Snapshot returns a deep copy of the latest Egress and Outbound Endpoint snapshot.
func (m *Monitor) Snapshot() Snapshot {
	m.mu.RLock()
	defer m.mu.RUnlock()

	return cloneSnapshot(m.snapshot)
}

// HasData reports whether the latest snapshot contains any Egress or Endpoint entries.
func (m *Monitor) HasData() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()

	return len(m.snapshot.LocalVPNs) > 0 ||
		len(m.snapshot.Outbounds) > 0 ||
		len(m.snapshot.Endpoints) > 0
}

// Poll refreshes Local VPN Egress, Outbound Endpoint TCP reachability + GeoIP, and Clash /connections attribution.
func (m *Monitor) Poll(ctx context.Context) Snapshot {
	localVPNEgress := m.pollLocalVPNs(ctx)
	endpointResults, outboundEgress := m.pollEndpoints(ctx)
	m.attributeRouterEgress(
		ctx,
		outboundEgress,
	)

	now := m.clock.Now()
	nextSnap := Snapshot{
		LocalVPNs: localVPNEgress,
		Outbounds: outboundEgress,
		Endpoints: endpointResults,
		UpdatedAt: now,
	}

	var pending []events.Event
	m.mu.Lock()
	m.snapshot = cloneSnapshot(nextSnap)
	names := slices.Sorted(maps.Keys(endpointResults))
	for _, name := range names {
		if ev, ok := m.recordEndpointStateLocked(endpointResults[name]); ok {
			pending = append(
				pending,
				ev,
			)
		}
	}
	m.mu.Unlock()

	if m.store != nil {
		for _, ev := range pending {
			m.store.Append(ev)
		}
	}

	return nextSnap
}

func (m *Monitor) pollLocalVPNs(ctx context.Context) map[string]Info {
	if m.localVPNs == nil {
		return nil
	}
	vpns := m.localVPNs()
	if len(vpns) == 0 {
		return nil
	}

	out := make(
		map[string]Info,
		len(vpns),
	)
	for _, vpn := range vpns {
		if vpn.Interface == "" {
			continue
		}
		info, err := m.resolver.ResolveForInterface(
			ctx,
			vpn.Interface,
		)
		if err == nil {
			out[vpn.Interface] = info
		}
	}

	if len(out) == 0 {
		return nil
	}

	return out
}

func (m *Monitor) pollEndpoints(ctx context.Context) (map[string]EndpointStatus, map[string]Info) {
	if len(m.endpoints) == 0 {
		return nil, map[string]Info{}
	}

	names := slices.Sorted(maps.Keys(m.endpoints))
	epStatuses := make(
		map[string]EndpointStatus,
		len(names),
	)
	outbounds := make(
		map[string]Info,
		len(names),
	)

	var mu sync.Mutex
	var wg sync.WaitGroup

	for _, name := range names {
		addr := m.endpoints[name]
		wg.Go(func() {
			epStatus := m.probeEndpointTCP(
				ctx,
				name,
				addr,
			)

			var info Info
			var hasInfo bool
			if ip, err := m.resolveEndpointIP(
				ctx,
				addr,
			); err == nil && ip != "" {
				if resolved, geoErr := m.resolver.ResolveIP(
					ctx,
					ip,
				); geoErr == nil {
					info = resolved
					hasInfo = true
				}
			}

			mu.Lock()
			epStatuses[name] = epStatus
			if hasInfo {
				outbounds[name] = info
			}
			mu.Unlock()
		})
	}
	wg.Wait()

	return epStatuses, outbounds
}

func (m *Monitor) probeEndpointTCP(
	ctx context.Context,
	outboundName string,
	addr string,
) EndpointStatus {
	dialCtx, cancel := context.WithTimeout(
		ctx,
		m.endpointTimeout,
	)
	defer cancel()

	wallStart := time.Now()
	conn, err := m.probe.DialTCPBound(
		dialCtx,
		m.physicalIface,
		addr,
	)
	elapsed := time.Since(wallStart)
	checkedAt := m.clock.Now()

	if err != nil {
		return EndpointStatus{
			Outbound:    outboundName,
			Address:     addr,
			Interface:   m.physicalIface,
			Status:      EndpointUnreachable,
			LatencyMs:   0,
			LastError:   err.Error(),
			LastChecked: checkedAt,
		}
	}

	_ = conn.Close()
	return EndpointStatus{
		Outbound:    outboundName,
		Address:     addr,
		Interface:   m.physicalIface,
		Status:      EndpointOK,
		LatencyMs:   int(elapsed.Milliseconds()),
		LastError:   "",
		LastChecked: checkedAt,
	}
}

func (m *Monitor) resolveEndpointIP(
	ctx context.Context,
	addr string,
) (string, error) {
	hostPart, _, err := net.SplitHostPort(addr)
	if err != nil {
		hostPart = strings.TrimSpace(addr)
	}
	if hostPart == "" {
		return "", fmt.Errorf(
			"empty endpoint host in %q",
			addr,
		)
	}

	if parsed, parseErr := netip.ParseAddr(hostPart); parseErr == nil {
		return parsed.String(), nil
	}

	ips, lookupErr := m.lookupIP(
		ctx,
		hostPart,
	)
	if lookupErr != nil || len(ips) == 0 {
		return "", fmt.Errorf(
			"lookup endpoint host %q: %w",
			hostPart,
			lookupErr,
		)
	}

	return ips[0], nil
}

func (m *Monitor) attributeRouterEgress(
	ctx context.Context,
	outbounds map[string]Info,
) {
	if m.routerClient == nil {
		return
	}

	var knownOutbounds map[string]struct{}
	if m.routerSnapshot != nil {
		snap := m.routerSnapshot()
		if snap == nil || snap.State != router.StateOnline {
			return
		}
		knownOutbounds = make(
			map[string]struct{},
			len(snap.Outbounds),
		)
		for _, ob := range snap.Outbounds {
			knownOutbounds[ob.Name] = struct{}{}
		}
	}

	targetHost := strings.ToLower(m.resolver.IPInfoHost())
	genBefore := m.resolver.Generation()

	m.mu.RLock()
	prevOutbound := m.attributedOutbound
	prevInfo := m.attributedInfo
	prevGen := m.attributedGen
	m.mu.RUnlock()

	if cachedInfo, ok := m.resolver.CachedForInterface(m.physicalIface); ok {
		if prevOutbound != "" &&
			prevGen == genBefore &&
			prevInfo.FetchedAt.Equal(cachedInfo.FetchedAt) &&
			prevInfo.IP == cachedInfo.IP {
			if _, exists := outbounds[prevOutbound]; !exists {
				outbounds[prevOutbound] = prevInfo
			}
			return
		}
	}

	// Poll Clash /connections concurrently while the ipinfo.io probe is in flight so
	// short-lived HTTP connections are observed before they close on the router.
	pollCtx, cancelPoll := context.WithCancel(ctx)
	var liveMatch string
	var pollWG sync.WaitGroup
	pollWG.Go(func() {
		ticker := time.NewTicker(attributionConnPollCadence)
		defer ticker.Stop()

		for {
			select {
			case <-pollCtx.Done():
				return
			case <-ticker.C:
				connsResp, connErr := m.routerClient.Connections(pollCtx)
				if connErr != nil {
					continue
				}
				if matched := matchConnectionOutbound(
					connsResp.Connections,
					targetHost,
					knownOutbounds,
				); matched != "" {
					liveMatch = matched
					return
				}
			}
		}
	})

	info, err := m.resolver.ResolveForInterface(
		ctx,
		m.physicalIface,
	)
	cancelPoll()
	pollWG.Wait()

	if err != nil {
		m.clearAttributedRouterEgress()
		return
	}

	matchedOutbound := liveMatch
	if matchedOutbound == "" {
		connsResp, connErr := m.routerClient.Connections(ctx)
		if connErr == nil {
			matchedOutbound = matchConnectionOutbound(
				connsResp.Connections,
				targetHost,
				knownOutbounds,
			)
		}
	}

	if matchedOutbound == "" {
		m.clearAttributedRouterEgress()
		return
	}

	m.mu.Lock()
	m.attributedOutbound = matchedOutbound
	m.attributedInfo = info
	m.attributedGen = m.resolver.Generation()
	m.mu.Unlock()

	// Do not overwrite explicit Outbound Endpoint GeoIP if already resolved.
	if _, exists := outbounds[matchedOutbound]; !exists {
		outbounds[matchedOutbound] = info
	}
}

func (m *Monitor) clearAttributedRouterEgress() {
	m.mu.Lock()
	m.attributedOutbound = ""
	m.attributedInfo = Info{
		IP:        "",
		Country:   "",
		City:      "",
		ASN:       "",
		Org:       "",
		Source:    "",
		FetchedAt: time.Time{},
	}
	m.attributedGen = 0
	m.mu.Unlock()
}

func matchConnectionOutbound(
	conns []router.Connection,
	targetHost string,
	knownOutbounds map[string]struct{},
) string {
	var bestConn *router.Connection
	for i := range conns {
		c := &conns[i]
		hostMatch := strings.EqualFold(
			c.Metadata.Host,
			targetHost,
		) || strings.EqualFold(
			c.Metadata.DestinationIP,
			targetHost,
		)
		if !hostMatch {
			continue
		}
		if bestConn == nil || c.Start.After(bestConn.Start) {
			bestConn = c
		}
	}

	if bestConn == nil {
		return ""
	}

	return router.PickConnectionOutbound(
		bestConn.Chains,
		knownOutbounds,
	)
}

func (m *Monitor) recordEndpointStateLocked(ep EndpointStatus) (events.Event, bool) {
	prev := m.states[ep.Outbound]
	next := endpointState{
		initialized: true,
		status:      ep.Status,
		downSince:   prev.downSince,
	}

	if !prev.initialized {
		if ep.Status == EndpointUnreachable {
			next.downSince = ep.LastChecked
		}
		m.states[ep.Outbound] = next
		return events.Event{
			ID:        0,
			Timestamp: time.Time{},
			Type:      "",
			Target:    "",
			Message:   "",
			Duration:  0,
		}, false
	}

	if ep.Status == EndpointUnreachable && prev.status != EndpointUnreachable {
		next.downSince = ep.LastChecked
		m.states[ep.Outbound] = next
		return events.Event{
			ID:        0,
			Timestamp: ep.LastChecked,
			Type:      events.TypeEndpointDown,
			Target:    ep.Outbound,
			Message: fmt.Sprintf(
				"outbound endpoint %s (%s) unreachable via %s: %s",
				ep.Outbound,
				ep.Address,
				ep.Interface,
				ep.LastError,
			),
			Duration: 0,
		}, true
	}

	if ep.Status == EndpointOK && prev.status == EndpointUnreachable {
		var outage time.Duration
		if !prev.downSince.IsZero() {
			outage = ep.LastChecked.Sub(prev.downSince)
		}
		next.downSince = time.Time{}
		m.states[ep.Outbound] = next
		return events.Event{
			ID:        0,
			Timestamp: ep.LastChecked,
			Type:      events.TypeEndpointRecovered,
			Target:    ep.Outbound,
			Message: fmt.Sprintf(
				"outbound endpoint %s (%s) recovered via %s (%dms)",
				ep.Outbound,
				ep.Address,
				ep.Interface,
				ep.LatencyMs,
			),
			Duration: outage,
		}, true
	}

	m.states[ep.Outbound] = next
	return events.Event{
		ID:        0,
		Timestamp: time.Time{},
		Type:      "",
		Target:    "",
		Message:   "",
		Duration:  0,
	}, false
}

func cloneSnapshot(s Snapshot) Snapshot {
	return Snapshot{
		LocalVPNs: maps.Clone(s.LocalVPNs),
		Outbounds: maps.Clone(s.Outbounds),
		Endpoints: maps.Clone(s.Endpoints),
		UpdatedAt: s.UpdatedAt,
	}
}
