package host_test

import (
	"context"
	"testing"
	"time"

	"github.com/godovdm/vpn-monitor/internal/clock"
	"github.com/godovdm/vpn-monitor/internal/events"
	"github.com/godovdm/vpn-monitor/internal/host"
)

type fakeProbe struct {
	interfaces   []host.Interface
	defaultRoute host.Route
	dnsServers   []string
	processes    []string
}

func (f *fakeProbe) Interfaces(_ context.Context) ([]host.Interface, error) {
	return f.interfaces, nil
}

func (f *fakeProbe) DefaultRoute(_ context.Context) (host.Route, error) {
	return f.defaultRoute, nil
}

func (f *fakeProbe) DNSServers(_ context.Context) ([]string, error) {
	return f.dnsServers, nil
}

func (f *fakeProbe) ProcessNames(_ context.Context) ([]string, error) {
	return f.processes, nil
}

func (f *fakeProbe) RouteForHost(_ context.Context, _ string) (host.Route, error) {
	return f.defaultRoute, nil
}

func TestCollectorFiltersSystemUtunAndClassifiesLocalVPNs(t *testing.T) {
	t.Parallel()

	start := time.Date(
		2026,
		time.March,
		15,
		12,
		0,
		0,
		0,
		time.UTC,
	)
	clk := clock.NewFake(start)
	store := events.NewRingStore(50)

	probe := &fakeProbe{
		interfaces: []host.Interface{
			{
				Name:       "lo0",
				IPv4:       []string{"127.0.0.1"},
				IPv6:       []string{"::1"},
				IsUp:       true,
				IsLoopback: true,
			},
			{
				Name:       "en0",
				IPv4:       []string{"192.168.1.42"},
				IPv6:       []string{"fe80::1"},
				IsUp:       true,
				IsLoopback: false,
			},
			{
				Name:       "en1",
				IPv4:       nil,
				IPv6:       nil,
				IsUp:       false,
				IsLoopback: false,
			},
			{
				// System-internal utun with only link-local IPv6: must be filtered out.
				Name:       "utun0",
				IPv4:       nil,
				IPv6:       []string{"fe80::1234:5678"},
				IsUp:       true,
				IsLoopback: false,
			},
			{
				// System-internal utun with no addresses: must be filtered out.
				Name:       "utun1",
				IPv4:       nil,
				IPv6:       nil,
				IsUp:       true,
				IsLoopback: false,
			},
			{
				// NetBird via 100.64.0.0/10.
				Name:       "utun3",
				IPv4:       []string{"100.84.12.5"},
				IPv6:       []string{"fe80::3"},
				IsUp:       true,
				IsLoopback: false,
			},
			{
				// Amnezia via process + IPv4 utun.
				Name:       "utun4",
				IPv4:       []string{"10.8.1.2"},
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
		processes:  []string{"/Applications/AmneziaVPN.app/Contents/MacOS/AmneziaVPN", "/usr/local/bin/netbird"},
	}

	collector := host.NewCollector(
		probe,
		store,
		clk,
	)
	snap, err := collector.Poll(context.Background())
	if err != nil {
		t.Fatalf(
			"Poll() error: %v",
			err,
		)
	}

	// Active interfaces should contain en0, utun3, utun4 (no lo0, en1, utun0, utun1).
	if len(snap.Interfaces) != 3 {
		t.Fatalf(
			"len(snap.Interfaces) = %d (%+v), want 3",
			len(snap.Interfaces),
			snap.Interfaces,
		)
	}

	if len(snap.LocalVPNs) != 2 {
		t.Fatalf(
			"len(snap.LocalVPNs) = %d (%+v), want 2",
			len(snap.LocalVPNs),
			snap.LocalVPNs,
		)
	}

	if snap.LocalVPNs[0].Kind != host.VPNKindNetBird || snap.LocalVPNs[0].Name != "NetBird" || snap.LocalVPNs[0].Interface != "utun3" {
		t.Errorf(
			"LocalVPNs[0] = %+v, want NetBird on utun3",
			snap.LocalVPNs[0],
		)
	}
	if snap.LocalVPNs[1].Kind != host.VPNKindAmnezia || snap.LocalVPNs[1].Name != "Amnezia" || snap.LocalVPNs[1].Interface != "utun4" {
		t.Errorf(
			"LocalVPNs[1] = %+v, want Amnezia on utun4",
			snap.LocalVPNs[1],
		)
	}

	// Initial poll establishes baseline; no transition events should be emitted.
	if got := store.List(0); len(got) != 0 {
		t.Fatalf(
			"expected 0 events on initial poll, got %d: %+v",
			len(got),
			got,
		)
	}
}

func TestCollectorClassifiesUnknownVPNWhenNoProcessMatches(t *testing.T) {
	t.Parallel()

	clk := clock.NewFake(time.Now().UTC())
	store := events.NewRingStore(10)
	probe := &fakeProbe{
		interfaces: []host.Interface{
			{
				Name:       "utun5",
				IPv4:       []string{"172.16.0.2"},
				IPv6:       nil,
				IsUp:       true,
				IsLoopback: false,
			},
		},
		defaultRoute: host.Route{
			Interface: "utun5",
			Gateway:   "",
		},
		dnsServers: []string{"1.1.1.1"},
		processes:  []string{"/sbin/launchd"},
	}

	collector := host.NewCollector(
		probe,
		store,
		clk,
	)
	snap, err := collector.Poll(context.Background())
	if err != nil {
		t.Fatalf(
			"Poll() error: %v",
			err,
		)
	}

	if len(snap.LocalVPNs) != 1 {
		t.Fatalf(
			"len(LocalVPNs) = %d, want 1",
			len(snap.LocalVPNs),
		)
	}
	if snap.LocalVPNs[0].Kind != host.VPNKindUnknown || snap.LocalVPNs[0].Name != "Unknown VPN (utun5)" {
		t.Errorf(
			"LocalVPNs[0] = %+v, want Unknown VPN (utun5)",
			snap.LocalVPNs[0],
		)
	}
}

func TestCollectorEmitsTransitionEvents(t *testing.T) {
	t.Parallel()

	start := time.Date(
		2026,
		time.March,
		15,
		12,
		0,
		0,
		0,
		time.UTC,
	)
	clk := clock.NewFake(start)
	store := events.NewRingStore(50)

	probe := &fakeProbe{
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

	collector := host.NewCollector(
		probe,
		store,
		clk,
	)
	if _, err := collector.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}

	// Poll 2: NetBird connects, DNS changes, default route changes.
	clk.Advance(5 * time.Second)
	probe.interfaces = append(
		probe.interfaces,
		host.Interface{
			Name:       "utun3",
			IPv4:       []string{"100.64.0.10"},
			IPv6:       nil,
			IsUp:       true,
			IsLoopback: false,
		},
	)
	probe.dnsServers = []string{"100.64.0.1", "192.168.2.1"}
	probe.defaultRoute = host.Route{
		Interface: "utun3",
		Gateway:   "100.64.0.1",
	}

	if _, err := collector.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}

	evs := store.List(0)
	if len(evs) != 3 {
		t.Fatalf(
			"expected 3 events after transition, got %d: %+v",
			len(evs),
			evs,
		)
	}
	wantTypes := []string{events.TypeVPNUp, events.TypeRouteChanged, events.TypeDNSChanged}
	for i, wantType := range wantTypes {
		if evs[i].Type != wantType {
			t.Errorf(
				"evs[%d].Type = %q, want %q",
				i,
				evs[i].Type,
				wantType,
			)
		}
		if !evs[i].Timestamp.Equal(start.Add(5 * time.Second)) {
			t.Errorf(
				"evs[%d].Timestamp = %v, want %v",
				i,
				evs[i].Timestamp,
				start.Add(5*time.Second),
			)
		}
	}

	// Poll 3: NetBird disconnects.
	clk.Advance(10 * time.Second)
	probe.interfaces = probe.interfaces[:1]

	if _, err := collector.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}

	evs = store.List(0)
	if len(evs) != 4 {
		t.Fatalf(
			"expected 4 total events, got %d: %+v",
			len(evs),
			evs,
		)
	}
	if evs[3].Type != events.TypeVPNDown || evs[3].Target != "utun3" {
		t.Errorf(
			"evs[3] = %+v, want vpn.down on utun3",
			evs[3],
		)
	}
}

func TestMacOSCommandParsers(t *testing.T) {
	t.Parallel()

	routeOut := `
   route to: default
destination: default
       mask: default
    gateway: 192.168.1.1
  interface: en0
      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>
`
	route := host.ParseRouteOutput(routeOut)
	if route.Interface != "en0" || route.Gateway != "192.168.1.1" {
		t.Errorf(
			"ParseRouteOutput = %+v, want en0/192.168.1.1",
			route,
		)
	}

	scutilOut := `
DNS configuration

resolver #1
  search domain[0] : lan
  nameserver[0] : 192.168.2.1
  nameserver[1] : 1.1.1.1
  if_index : 14 (en0)
  flags    : Request A records

resolver #2
  domain   : local
  options  : mdns
  nameserver[0] : 192.168.2.1
`
	dns := host.ParseScutilDNSOutput(scutilOut)
	if len(dns) != 2 || dns[0] != "192.168.2.1" || dns[1] != "1.1.1.1" {
		t.Errorf(
			"ParseScutilDNSOutput = %v, want [192.168.2.1 1.1.1.1]",
			dns,
		)
	}
}
