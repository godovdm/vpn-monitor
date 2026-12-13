package clock

import (
	"sync"
	"time"
)

// Clock provides current time and tickers so time-dependent logic is testable.
type Clock interface {
	Now() time.Time
	NewTicker(d time.Duration) Ticker
}

// Ticker delivers periodic ticks on C until Stop is called.
type Ticker interface {
	C() <-chan time.Time
	Stop()
}

// RealClock delegates to the standard library time package.
type RealClock struct{}

// NewReal returns a Clock backed by real wall-clock time.
func NewReal() *RealClock {
	return &RealClock{}
}

// Now returns the current local time.
func (*RealClock) Now() time.Time {
	return time.Now()
}

// NewTicker creates a real time.Ticker wrapped in Ticker.
func (*RealClock) NewTicker(d time.Duration) Ticker {
	return &realTicker{
		ticker: time.NewTicker(d),
	}
}

type realTicker struct {
	ticker *time.Ticker
}

func (r *realTicker) C() <-chan time.Time {
	return r.ticker.C
}

func (r *realTicker) Stop() {
	r.ticker.Stop()
}

// FakeClock is a deterministic Clock for tests.
type FakeClock struct {
	mu      sync.Mutex
	now     time.Time
	tickers []*fakeTicker
}

// NewFake returns a FakeClock initialized to start.
func NewFake(start time.Time) *FakeClock {
	return &FakeClock{
		mu:      sync.Mutex{},
		now:     start,
		tickers: nil,
	}
}

// Now returns the current fake time.
func (f *FakeClock) Now() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.now
}

// Set moves the fake clock to t and triggers any due tickers.
func (f *FakeClock) Set(t time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.now = t
	f.fireTickersLocked()
}

// Advance moves the fake clock forward by d and triggers any due tickers.
func (f *FakeClock) Advance(d time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.now = f.now.Add(d)
	f.fireTickersLocked()
}

// NewTicker creates a ticker driven by Advance/Set calls on this FakeClock.
func (f *FakeClock) NewTicker(d time.Duration) Ticker {
	if d <= 0 {
		panic("clock: non-positive interval for NewTicker")
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	ft := &fakeTicker{
		clock:    f,
		interval: d,
		next:     f.now.Add(d),
		ch: make(
			chan time.Time,
			1,
		),
		stopped: false,
	}
	f.tickers = append(
		f.tickers,
		ft,
	)

	return ft
}

func (f *FakeClock) fireTickersLocked() {
	for _, ft := range f.tickers {
		if ft.stopped {
			continue
		}

		for !f.now.Before(ft.next) {
			tickTime := ft.next
			ft.next = ft.next.Add(ft.interval)
			select {
			case ft.ch <- tickTime:
			default:
			}
		}
	}
}

type fakeTicker struct {
	clock    *FakeClock
	interval time.Duration
	next     time.Time
	ch       chan time.Time
	stopped  bool
}

func (ft *fakeTicker) C() <-chan time.Time {
	return ft.ch
}

func (ft *fakeTicker) Stop() {
	ft.clock.mu.Lock()
	defer ft.clock.mu.Unlock()

	ft.stopped = true
}
