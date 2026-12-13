package egress_test

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/godovdm/vpn-monitor/internal/clock"
	"github.com/godovdm/vpn-monitor/internal/egress"
	"github.com/godovdm/vpn-monitor/internal/events"
)

type recordedHTTP struct {
	iface string
	url   string
}

type recordedDial struct {
	iface string
	addr  string
}

type fakeNetProbe struct {
	mu         sync.Mutex
	httpCalls  []recordedHTTP
	dialCalls  []recordedDial
	httpClient *http.Client
	dialFn     func(ctx context.Context, iface string, addr string) (net.Conn, error)
}

func (f *fakeNetProbe) DialTCPBound(
	ctx context.Context,
	iface string,
	addr string,
) (net.Conn, error) {
	f.mu.Lock()
	f.dialCalls = append(
		f.dialCalls,
		recordedDial{
			iface: iface,
			addr:  addr,
		},
	)
	fn := f.dialFn
	f.mu.Unlock()

	if fn != nil {
		return fn(
			ctx,
			iface,
			addr,
		)
	}

	var dialer net.Dialer
	return dialer.DialContext(
		ctx,
		"tcp",
		addr,
	)
}

func (f *fakeNetProbe) DoBoundHTTP(
	ctx context.Context,
	iface string,
	req *http.Request,
) (*http.Response, error) {
	f.mu.Lock()
	f.httpCalls = append(
		f.httpCalls,
		recordedHTTP{
			iface: iface,
			url:   req.URL.String(),
		},
	)
	hc := f.httpClient
	f.mu.Unlock()

	if hc == nil {
		hc = http.DefaultClient
	}

	return hc.Do(req.Clone(ctx))
}

func (f *fakeNetProbe) lastHTTPCall() (recordedHTTP, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if len(f.httpCalls) == 0 {
		return recordedHTTP{
			iface: "",
			url:   "",
		}, false
	}

	return f.httpCalls[len(f.httpCalls)-1], true
}

func (f *fakeNetProbe) dialHistory() []recordedDial {
	f.mu.Lock()
	defer f.mu.Unlock()

	out := make(
		[]recordedDial,
		len(f.dialCalls),
	)
	copy(
		out,
		f.dialCalls,
	)
	return out
}

func TestResolverIPInfoBoundInterfaceAndASN(t *testing.T) {
	t.Parallel()

	ipinfoSrv := httptest.NewServer(
		http.HandlerFunc(
			func(
				w http.ResponseWriter,
				r *http.Request,
			) {
				if r.URL.Path != "/json" {
					http.NotFound(
						w,
						r,
					)
					return
				}
				w.Header().Set(
					"Content-Type",
					"application/json",
				)
				_ = json.NewEncoder(w).Encode(map[string]string{
					"ip":      "185.220.101.42",
					"country": "NL",
					"city":    "Amsterdam",
					"org":     "AS12345 Example Hosting B.V.",
				})
			},
		),
	)
	defer ipinfoSrv.Close()

	now := time.Date(
		2026,
		time.March,
		15,
		12,
		0,
		0,
		0,
		time.UTC,
	)
	clk := clock.NewFake(now)
	probe := &fakeNetProbe{
		mu:         sync.Mutex{},
		httpCalls:  nil,
		dialCalls:  nil,
		httpClient: ipinfoSrv.Client(),
		dialFn:     nil,
	}

	resolver := egress.NewResolver(
		probe,
		clk,
		egress.WithIPInfoBaseURL(ipinfoSrv.URL),
		egress.WithCacheTTL(30*time.Minute),
	)

	info, err := resolver.ResolveForInterface(
		context.Background(),
		"utun3",
	)
	if err != nil {
		t.Fatalf(
			"ResolveForInterface(utun3) error: %v",
			err,
		)
	}

	if info.IP != "185.220.101.42" {
		t.Errorf(
			"IP = %q, want 185.220.101.42",
			info.IP,
		)
	}
	if info.Country != "NL" || info.City != "Amsterdam" {
		t.Errorf(
			"Country/City = %q/%q, want NL/Amsterdam",
			info.Country,
			info.City,
		)
	}
	if info.ASN != "AS12345" || info.Org != "Example Hosting B.V." {
		t.Errorf(
			"ASN/Org = %q/%q, want AS12345 / Example Hosting B.V.",
			info.ASN,
			info.Org,
		)
	}
	if info.Source != "ipinfo.io" {
		t.Errorf(
			"Source = %q, want ipinfo.io",
			info.Source,
		)
	}
	if !info.FetchedAt.Equal(now) {
		t.Errorf(
			"FetchedAt = %v, want %v",
			info.FetchedAt,
			now,
		)
	}

	call, ok := probe.lastHTTPCall()
	if !ok || call.iface != "utun3" {
		t.Errorf(
			"bound interface = %q (ok=%v), want utun3",
			call.iface,
			ok,
		)
	}
}

func TestResolverFallsBackToCloudflareTrace(t *testing.T) {
	t.Parallel()

	ipinfoSrv := httptest.NewServer(
		http.HandlerFunc(
			func(
				w http.ResponseWriter,
				_ *http.Request,
			) {
				w.WriteHeader(http.StatusTooManyRequests)
			},
		),
	)
	defer ipinfoSrv.Close()

	cfSrv := httptest.NewServer(
		http.HandlerFunc(
			func(
				w http.ResponseWriter,
				_ *http.Request,
			) {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("fl=29f123\nh=cloudflare.com\nip=91.198.174.192\nts=1710000000\nloc=DE\n"))
			},
		),
	)
	defer cfSrv.Close()

	now := time.Date(
		2026,
		time.March,
		15,
		12,
		0,
		0,
		0,
		time.UTC,
	)
	clk := clock.NewFake(now)
	probe := &fakeNetProbe{
		mu:         sync.Mutex{},
		httpCalls:  nil,
		dialCalls:  nil,
		httpClient: cfSrv.Client(),
		dialFn:     nil,
	}

	resolver := egress.NewResolver(
		probe,
		clk,
		egress.WithIPInfoBaseURL(ipinfoSrv.URL),
		egress.WithCloudflareTraceURL(cfSrv.URL),
	)

	info, err := resolver.ResolveForInterface(
		context.Background(),
		"utun4",
	)
	if err != nil {
		t.Fatalf(
			"ResolveForInterface fallback error: %v",
			err,
		)
	}

	if info.IP != "91.198.174.192" {
		t.Errorf(
			"IP = %q, want 91.198.174.192",
			info.IP,
		)
	}
	if info.Country != "DE" {
		t.Errorf(
			"Country = %q, want DE",
			info.Country,
		)
	}
	if info.Source != "cloudflare" {
		t.Errorf(
			"Source = %q, want cloudflare",
			info.Source,
		)
	}
}

func TestResolverResolveIPAndCacheTTLAndInvalidation(t *testing.T) {
	t.Parallel()

	var hits atomic.Int32
	ipinfoSrv := httptest.NewServer(
		http.HandlerFunc(
			func(
				w http.ResponseWriter,
				r *http.Request,
			) {
				n := hits.Add(1)
				if r.URL.Path != "/185.10.20.30/json" {
					http.NotFound(
						w,
						r,
					)
					return
				}
				city := "Frankfurt"
				if n >= 2 {
					city = "Berlin"
				}
				w.Header().Set(
					"Content-Type",
					"application/json",
				)
				_ = json.NewEncoder(w).Encode(map[string]string{
					"ip":      "185.10.20.30",
					"country": "DE",
					"city":    city,
					"org":     "AS24940 Hetzner Online GmbH",
				})
			},
		),
	)
	defer ipinfoSrv.Close()

	now := time.Date(
		2026,
		time.March,
		15,
		12,
		0,
		0,
		0,
		time.UTC,
	)
	clk := clock.NewFake(now)
	probe := &fakeNetProbe{
		mu:         sync.Mutex{},
		httpCalls:  nil,
		dialCalls:  nil,
		httpClient: ipinfoSrv.Client(),
		dialFn:     nil,
	}

	resolver := egress.NewResolver(
		probe,
		clk,
		egress.WithIPInfoBaseURL(ipinfoSrv.URL),
		egress.WithCacheTTL(30*time.Minute),
	)

	first, err := resolver.ResolveIP(
		context.Background(),
		"185.10.20.30",
	)
	if err != nil {
		t.Fatalf(
			"first ResolveIP error: %v",
			err,
		)
	}
	if first.City != "Frankfurt" || hits.Load() != 1 {
		t.Fatalf(
			"first = %+v, hits = %d, want Frankfurt / 1",
			first,
			hits.Load(),
		)
	}

	// Within 30 minutes: served from cache.
	clk.Advance(29 * time.Minute)
	cached, err := resolver.ResolveIP(
		context.Background(),
		"185.10.20.30",
	)
	if err != nil {
		t.Fatalf(
			"cached ResolveIP error: %v",
			err,
		)
	}
	if cached.City != "Frankfurt" || hits.Load() != 1 {
		t.Fatalf(
			"cached = %+v, hits = %d, want Frankfurt / 1",
			cached,
			hits.Load(),
		)
	}

	// Past 30 minutes: cache expires and re-fetches.
	clk.Advance(2 * time.Minute)
	refreshed, err := resolver.ResolveIP(
		context.Background(),
		"185.10.20.30",
	)
	if err != nil {
		t.Fatalf(
			"refreshed ResolveIP error: %v",
			err,
		)
	}
	if refreshed.City != "Berlin" || hits.Load() != 2 {
		t.Fatalf(
			"refreshed = %+v, hits = %d, want Berlin / 2",
			refreshed,
			hits.Load(),
		)
	}

	// Manual Invalidate() forces next lookup to hit server again.
	resolver.Invalidate()
	_, err = resolver.ResolveIP(
		context.Background(),
		"185.10.20.30",
	)
	if err != nil {
		t.Fatalf(
			"post-invalidate ResolveIP error: %v",
			err,
		)
	}
	if hits.Load() != 3 {
		t.Errorf(
			"hits after Invalidate = %d, want 3",
			hits.Load(),
		)
	}
}

func TestResolverAutoInvalidatesOnNetworkAndVPNEvents(t *testing.T) {
	t.Parallel()

	var hits atomic.Int32
	ipinfoSrv := httptest.NewServer(
		http.HandlerFunc(
			func(
				w http.ResponseWriter,
				_ *http.Request,
			) {
				hits.Add(1)
				w.Header().Set(
					"Content-Type",
					"application/json",
				)
				_ = json.NewEncoder(w).Encode(map[string]string{
					"ip":      "203.0.113.10",
					"country": "US",
					"city":    "New York",
					"org":     "AS64500 Example Net",
				})
			},
		),
	)
	defer ipinfoSrv.Close()

	now := time.Date(
		2026,
		time.March,
		15,
		12,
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
	probe := &fakeNetProbe{
		mu:         sync.Mutex{},
		httpCalls:  nil,
		dialCalls:  nil,
		httpClient: ipinfoSrv.Client(),
		dialFn:     nil,
	}

	resolver := egress.NewResolver(
		probe,
		clk,
		egress.WithIPInfoBaseURL(ipinfoSrv.URL),
		egress.WithCacheTTL(30*time.Minute),
	)

	if _, err := resolver.ResolveDefault(context.Background()); err != nil {
		t.Fatalf(
			"ResolveDefault error: %v",
			err,
		)
	}
	if hits.Load() != 1 {
		t.Fatalf(
			"hits = %d, want 1",
			hits.Load(),
		)
	}

	// Unrelated event does not invalidate.
	if resolver.HandleEvent(events.Event{
		ID:        1,
		Timestamp: now,
		Type:      events.TypeDNSChanged,
		Target:    "dns",
		Message:   "dns changed",
		Duration:  0,
	}) {
		t.Errorf("HandleEvent(dns.changed) returned true, want false")
	}

	// Each of vpn.up, vpn.down, route.changed invalidates.
	for _, evType := range []string{
		events.TypeVPNUp,
		events.TypeVPNDown,
		events.TypeRouteChanged,
	} {
		expectedBefore := hits.Load()
		if !resolver.HandleEvent(events.Event{
			ID:        2,
			Timestamp: now,
			Type:      evType,
			Target:    "utun3",
			Message:   "state changed",
			Duration:  0,
		}) {
			t.Errorf(
				"HandleEvent(%s) returned false, want true",
				evType,
			)
		}

		if _, err := resolver.ResolveDefault(context.Background()); err != nil {
			t.Fatalf(
				"ResolveDefault after %s error: %v",
				evType,
				err,
			)
		}
		if hits.Load() != expectedBefore+1 {
			t.Errorf(
				"hits after %s = %d, want %d",
				evType,
				hits.Load(),
				expectedBefore+1,
			)
		}
	}

	// Also test WatchEvents live subscription.
	watchCtx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan struct{})
	go func() {
		defer close(done)
		resolver.WatchEvents(
			watchCtx,
			store,
		)
	}()

	// Give Subscribe a moment to register.
	time.Sleep(15 * time.Millisecond)

	beforeWatch := hits.Load()
	store.Append(events.Event{
		ID:        0,
		Timestamp: now,
		Type:      events.TypeRouteChanged,
		Target:    "default",
		Message:   "default route changed",
		Duration:  0,
	})

	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if _, err := resolver.ResolveDefault(context.Background()); err != nil {
			t.Fatalf(
				"ResolveDefault error: %v",
				err,
			)
		}
		if hits.Load() > beforeWatch {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if hits.Load() <= beforeWatch {
		t.Errorf(
			"WatchEvents did not invalidate cache on route.changed (hits=%d, before=%d)",
			hits.Load(),
			beforeWatch,
		)
	}

	cancel()
	<-done
}
