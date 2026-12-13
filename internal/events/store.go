package events

import (
	"context"
	"sync"
	"time"
)

const (
	// Host layer events.
	TypeVPNUp        = "vpn.up"
	TypeVPNDown      = "vpn.down"
	TypeDNSChanged   = "dns.changed"
	TypeRouteChanged = "route.changed"

	// Router layer events.
	TypeOutboundDown      = "outbound.down"
	TypeOutboundRecovered = "outbound.recovered"
	TypeRouterOffline     = "router.offline"
	TypeRouterOnline      = "router.online"

	// Outbound Endpoint events.
	TypeEndpointDown      = "endpoint.down"
	TypeEndpointRecovered = "endpoint.recovered"

	// Canary events.
	TypeCanaryDown       = "canary.down"
	TypeCanaryRecovered  = "canary.recovered"
	TypeCanaryWrongRoute = "canary.wrong_route"

	defaultCapacity       = 500
	subscriberBufferLimit = 64
)

// Event is an immutable record of a state transition observed by the daemon.
type Event struct {
	ID        uint64        `json:"id"`
	Timestamp time.Time     `json:"timestamp"`
	Type      string        `json:"type"`
	Target    string        `json:"target,omitempty"`
	Message   string        `json:"message"`
	Duration  time.Duration `json:"duration,omitempty"`
}

// Store is the narrow storage seam for Event history and live subscriptions.
type Store interface {
	Append(event Event) Event
	List(limit int) []Event
	Subscribe(ctx context.Context) <-chan Event
}

// RingStore is an in-memory ring-buffer implementation of Store.
type RingStore struct {
	mu          sync.RWMutex
	buf         []Event
	head        int
	count       int
	nextID      uint64
	nextSubID   uint64
	subscribers map[uint64]chan Event
}

// NewRingStore creates a RingStore with the given maximum capacity.
func NewRingStore(capacity int) *RingStore {
	if capacity <= 0 {
		capacity = defaultCapacity
	}

	return &RingStore{
		mu:          sync.RWMutex{},
		buf:         make([]Event, capacity),
		head:        0,
		count:       0,
		nextID:      0,
		nextSubID:   0,
		subscribers: map[uint64]chan Event{},
	}
}

// Append records event in the ring buffer and broadcasts it to active subscribers.
func (s *RingStore) Append(event Event) Event {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.nextID++
	event.ID = s.nextID

	idx := (s.head + s.count) % len(s.buf)
	if s.count == len(s.buf) {
		s.buf[s.head] = event
		s.head = (s.head + 1) % len(s.buf)
	} else {
		s.buf[idx] = event
		s.count++
	}

	for _, ch := range s.subscribers {
		select {
		case ch <- event:
		default:
		}
	}

	return event
}

// List returns up to limit most recent events in chronological order (oldest first).
// If limit <= 0 or exceeds the stored count, all stored events are returned.
func (s *RingStore) List(limit int) []Event {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.count == 0 {
		return []Event{}
	}

	n := s.count
	if limit > 0 && limit < n {
		n = limit
	}

	startOffset := s.count - n
	out := make(
		[]Event,
		n,
	)
	for i := range n {
		idx := (s.head + startOffset + i) % len(s.buf)
		out[i] = s.buf[idx]
	}

	return out
}

// Subscribe returns a channel that receives newly appended events until ctx is canceled.
func (s *RingStore) Subscribe(ctx context.Context) <-chan Event {
	ch := make(
		chan Event,
		subscriberBufferLimit,
	)

	s.mu.Lock()
	s.nextSubID++
	subID := s.nextSubID
	s.subscribers[subID] = ch
	s.mu.Unlock()

	go func() {
		<-ctx.Done()

		s.mu.Lock()
		delete(
			s.subscribers,
			subID,
		)
		s.mu.Unlock()

		close(ch)
	}()

	return ch
}
