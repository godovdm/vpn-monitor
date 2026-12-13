package host

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"

	"github.com/godovdm/vpn-monitor/internal/clock"
	"github.com/godovdm/vpn-monitor/internal/events"
)

var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

// Collector polls HostProbe, classifies Local VPNs, and records transition events.
type Collector struct {
	probe HostProbe
	store events.Store
	clock clock.Clock

	mu             sync.RWMutex
	hasInitialized bool
	snapshot       Snapshot
}

// NewCollector constructs a host network Collector.
func NewCollector(
	probe HostProbe,
	store events.Store,
	clk clock.Clock,
) *Collector {
	return &Collector{
		probe:          probe,
		store:          store,
		clock:          clk,
		mu:             sync.RWMutex{},
		hasInitialized: false,
		snapshot: Snapshot{
			Interfaces: nil,
			LocalVPNs:  nil,
			DefaultRoute: Route{
				Interface: "",
				Gateway:   "",
			},
			DNSServers: nil,
			UpdatedAt:  clk.Now(),
		},
	}
}

// Snapshot returns the most recently collected host snapshot.
func (c *Collector) Snapshot() Snapshot {
	c.mu.RLock()
	defer c.mu.RUnlock()

	return cloneSnapshot(c.snapshot)
}

// Poll queries the OS via HostProbe, updates the snapshot, and emits transition events.
func (c *Collector) Poll(ctx context.Context) (Snapshot, error) {
	rawIfaces, err := c.probe.Interfaces(ctx)
	if err != nil {
		return Snapshot{}, fmt.Errorf(
			"probe interfaces: %w",
			err,
		)
	}

	defaultRoute, err := c.probe.DefaultRoute(ctx)
	if err != nil {
		return Snapshot{}, fmt.Errorf(
			"probe default route: %w",
			err,
		)
	}

	dnsServers, err := c.probe.DNSServers(ctx)
	if err != nil {
		return Snapshot{}, fmt.Errorf(
			"probe dns servers: %w",
			err,
		)
	}

	processes, err := c.probe.ProcessNames(ctx)
	if err != nil {
		// Process inspection is best-effort for VPN classification.
		processes = nil
	}

	activeIfaces, vpns := filterAndClassify(
		rawIfaces,
		processes,
	)

	now := c.clock.Now()
	next := Snapshot{
		Interfaces:   activeIfaces,
		LocalVPNs:    vpns,
		DefaultRoute: defaultRoute,
		DNSServers:   slices.Clone(dnsServers),
		UpdatedAt:    now,
	}

	c.mu.Lock()
	prev := c.snapshot
	initialized := c.hasInitialized
	c.snapshot = next
	c.hasInitialized = true
	c.mu.Unlock()

	if initialized && c.store != nil {
		c.emitTransitions(
			prev,
			next,
		)
	}

	return cloneSnapshot(next), nil
}

func (c *Collector) emitTransitions(
	prev Snapshot,
	next Snapshot,
) {
	prevVPNs := make(
		map[string]LocalVPN,
		len(prev.LocalVPNs),
	)
	for _, vpn := range prev.LocalVPNs {
		prevVPNs[vpn.Interface] = vpn
	}

	nextVPNs := make(
		map[string]LocalVPN,
		len(next.LocalVPNs),
	)
	for _, vpn := range next.LocalVPNs {
		nextVPNs[vpn.Interface] = vpn
	}

	for _, vpn := range next.LocalVPNs {
		if _, existed := prevVPNs[vpn.Interface]; !existed {
			c.store.Append(events.Event{
				ID:        0,
				Timestamp: next.UpdatedAt,
				Type:      events.TypeVPNUp,
				Target:    vpn.Interface,
				Message: fmt.Sprintf(
					"%s (%s) connected on %s",
					vpn.Name,
					vpn.IPv4,
					vpn.Interface,
				),
				Duration: 0,
			})
		}
	}

	for _, vpn := range prev.LocalVPNs {
		if _, exists := nextVPNs[vpn.Interface]; !exists {
			c.store.Append(events.Event{
				ID:        0,
				Timestamp: next.UpdatedAt,
				Type:      events.TypeVPNDown,
				Target:    vpn.Interface,
				Message: fmt.Sprintf(
					"%s disconnected from %s",
					vpn.Name,
					vpn.Interface,
				),
				Duration: 0,
			})
		}
	}

	if prev.DefaultRoute != next.DefaultRoute {
		c.store.Append(events.Event{
			ID:        0,
			Timestamp: next.UpdatedAt,
			Type:      events.TypeRouteChanged,
			Target:    "default",
			Message: fmt.Sprintf(
				"default route changed: %s -> %s",
				formatRoute(prev.DefaultRoute),
				formatRoute(next.DefaultRoute),
			),
			Duration: 0,
		})
	}

	if !slices.Equal(
		prev.DNSServers,
		next.DNSServers,
	) {
		c.store.Append(events.Event{
			ID:        0,
			Timestamp: next.UpdatedAt,
			Type:      events.TypeDNSChanged,
			Target:    "dns",
			Message: fmt.Sprintf(
				"DNS changed: [%s] -> [%s]",
				strings.Join(
					prev.DNSServers,
					", ",
				),
				strings.Join(
					next.DNSServers,
					", ",
				),
			),
			Duration: 0,
		})
	}
}

func filterAndClassify(
	raw []Interface,
	processes []string,
) ([]Interface, []LocalVPN) {
	hasAmnezia := hasProcessMatching(
		processes,
		"amneziavpn",
		"amneziawg",
	)
	hasNetBirdProc := hasProcessMatching(
		processes,
		"netbird",
	)

	active := make(
		[]Interface,
		0,
		len(raw),
	)
	var utuns []Interface

	for _, iface := range raw {
		if !iface.IsUp || iface.IsLoopback {
			continue
		}

		isUtun := strings.HasPrefix(
			iface.Name,
			"utun",
		)
		if isUtun {
			// System-internal utun* interfaces have no IPv4 (or only link-local IPv6).
			if len(iface.IPv4) == 0 {
				continue
			}
			utuns = append(
				utuns,
				iface,
			)
		} else if len(iface.IPv4) == 0 && len(iface.IPv6) == 0 {
			continue
		}

		active = append(
			active,
			Interface{
				Name:       iface.Name,
				IPv4:       slices.Clone(iface.IPv4),
				IPv6:       slices.Clone(iface.IPv6),
				IsUp:       iface.IsUp,
				IsLoopback: iface.IsLoopback,
			},
		)
	}

	// First pass: check if any utun already matches NetBird's 100.64.0.0/10 range.
	netbirdMatchedByIP := false
	for _, u := range utuns {
		if hasCGNATIPv4(u.IPv4) {
			netbirdMatchedByIP = true
			break
		}
	}

	vpns := make(
		[]LocalVPN,
		0,
		len(utuns),
	)
	for _, u := range utuns {
		primaryIP := u.IPv4[0]
		switch {
		case hasCGNATIPv4(u.IPv4):
			vpns = append(
				vpns,
				LocalVPN{
					Name:      string(VPNKindNetBird),
					Kind:      VPNKindNetBird,
					Interface: u.Name,
					IPv4:      primaryIP,
				},
			)
		case hasAmnezia:
			vpns = append(
				vpns,
				LocalVPN{
					Name:      string(VPNKindAmnezia),
					Kind:      VPNKindAmnezia,
					Interface: u.Name,
					IPv4:      primaryIP,
				},
			)
		case hasNetBirdProc && !netbirdMatchedByIP:
			netbirdMatchedByIP = true
			vpns = append(
				vpns,
				LocalVPN{
					Name:      string(VPNKindNetBird),
					Kind:      VPNKindNetBird,
					Interface: u.Name,
					IPv4:      primaryIP,
				},
			)
		default:
			vpns = append(
				vpns,
				LocalVPN{
					Name: fmt.Sprintf(
						"%s (%s)",
						VPNKindUnknown,
						u.Name,
					),
					Kind:      VPNKindUnknown,
					Interface: u.Name,
					IPv4:      primaryIP,
				},
			)
		}
	}

	return active, vpns
}

func hasCGNATIPv4(addrs []string) bool {
	for _, s := range addrs {
		addr, err := netip.ParseAddr(s)
		if err != nil {
			continue
		}
		if cgnatPrefix.Contains(addr) {
			return true
		}
	}

	return false
}

func hasProcessMatching(
	processes []string,
	needles ...string,
) bool {
	for _, proc := range processes {
		lower := strings.ToLower(proc)
		for _, needle := range needles {
			if strings.Contains(
				lower,
				needle,
			) {
				return true
			}
		}
	}

	return false
}

func formatRoute(r Route) string {
	if r.Interface == "" && r.Gateway == "" {
		return "none"
	}
	if r.Gateway == "" {
		return r.Interface
	}

	return fmt.Sprintf(
		"%s via %s",
		r.Interface,
		r.Gateway,
	)
}

func cloneSnapshot(s Snapshot) Snapshot {
	ifaces := make(
		[]Interface,
		len(s.Interfaces),
	)
	for i, iface := range s.Interfaces {
		ifaces[i] = Interface{
			Name:       iface.Name,
			IPv4:       slices.Clone(iface.IPv4),
			IPv6:       slices.Clone(iface.IPv6),
			IsUp:       iface.IsUp,
			IsLoopback: iface.IsLoopback,
		}
	}

	return Snapshot{
		Interfaces:   ifaces,
		LocalVPNs:    slices.Clone(s.LocalVPNs),
		DefaultRoute: s.DefaultRoute,
		DNSServers:   slices.Clone(s.DNSServers),
		UpdatedAt:    s.UpdatedAt,
	}
}
