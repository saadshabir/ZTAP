package flow

import (
	"context"
	"errors"
	"sync"
	"time"
)

// Monitor owns a single reader session. A nil cancel means it has never
// started. A nil subscriber map means the session is permanently closed.
type Monitor struct {
	mu                 sync.RWMutex
	reader             FlowReader
	cancel             context.CancelFunc
	done               chan struct{}
	subscribers        map[chan FlowEvent]func()
	readerErr, stopErr error
	onDiscard          func(int)
}

// SetDiscardObserver reports buffered raw records discarded when stopping.
// Configure it before starting the monitor.
func (m *Monitor) SetDiscardObserver(observer func(int)) { m.onDiscard = observer }

// FlowReader is the platform-specific interface for reading flow events.
type FlowReader interface {
	// Start begins reading flow events from the kernel.
	Start(ctx context.Context, eventCh chan<- RawFlowEvent) error
	// Stop stops the reader.
	Stop() error
	// Available returns true if the reader can be used on this platform.
	Available() bool
}

// NewMonitor creates a new flow monitor with the given reader.
func NewMonitor(reader FlowReader) *Monitor {
	return &Monitor{
		done:        make(chan struct{}),
		subscribers: make(map[chan FlowEvent]func()),
		reader:      reader,
	}
}

// Start begins monitoring flow events.
func (m *Monitor) Start(ctx context.Context) error {
	if ctx == nil {
		return errors.New("flow monitor context is nil")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if m.reader == nil {
		return errors.New("flow monitor reader is nil")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cancel != nil || m.subscribers == nil {
		return errors.New("flow monitor already started or stopped")
	}
	if !m.reader.Available() {
		return errors.New("flow monitor reader is unavailable")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	ctx, m.cancel = context.WithCancel(ctx)
	raw := make(chan RawFlowEvent, 1000)
	go func() {
		defer close(raw)
		if ctx.Err() != nil {
			return
		}
		err := m.reader.Start(ctx, raw)
		m.mu.Lock()
		if ctx.Err() == nil {
			m.readerErr = err
		}
		m.mu.Unlock()
	}()
	go m.processEvents(ctx, raw)
	return nil
}

// Stop joins both the reader and fan-out, including shutdown accounting.
func (m *Monitor) Stop() error {
	m.mu.Lock()
	if m.cancel == nil {
		if m.subscribers != nil {
			close(m.done)
		}
		m.closeSubscribersLocked()
		m.mu.Unlock()
		return nil
	}
	m.cancel()
	m.mu.Unlock()
	<-m.done
	return m.stopErr
}

// Err reports a terminal reader error after the monitor's subscriptions have
// closed. Context cancellation and an intentional Stop are not reported as
// reader failures.
func (m *Monitor) Err() error {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.readerErr
}

// SubscribeBeforeStart registers a subscriber before Start launches the
// reader. This prevents fast readers from dropping startup events between
// Start and a later subscription. It is closed if the monitor has
// already been stopped.
func (m *Monitor) SubscribeBeforeStart(ctx context.Context) <-chan FlowEvent {
	return m.SubscribeWithDrops(ctx, true, nil)
}

// SubscribeWithDrops observes full-channel losses for one consumer. onDrop
// runs during fan-out and must return immediately.
func (m *Monitor) SubscribeWithDrops(ctx context.Context, allowBeforeStart bool, onDrop func()) <-chan FlowEvent {
	ch := make(chan FlowEvent, 100)
	m.mu.Lock()
	defer m.mu.Unlock()
	if ctx == nil || ctx.Err() != nil || m.subscribers == nil || (!allowBeforeStart && m.cancel == nil) {
		close(ch)
		return ch
	}
	m.subscribers[ch] = onDrop
	if ctx.Done() != nil {
		go func() {
			select {
			case <-m.done:
				return
			case <-ctx.Done():
				m.mu.Lock()
				defer m.mu.Unlock()
				if _, ok := m.subscribers[ch]; ok {
					delete(m.subscribers, ch)
					close(ch)
				}
			}
		}()
	}
	return ch
}

func (m *Monitor) processEvents(ctx context.Context, raw <-chan RawFlowEvent) {
	defer close(m.done)
	boot := getBootTime()
	discarded := 0
loop:
	for {
		select {
		case <-ctx.Done():
			break loop
		case record, ok := <-raw:
			if !ok {
				break loop
			}
			event := observeFlowEvent(record, boot, time.Now(), uptimeNsFunc())
			m.mu.RLock()
			if ctx.Err() != nil {
				m.mu.RUnlock()
				discarded++
				break loop
			}
			for ch, drop := range m.subscribers {
				select {
				case ch <- event:
				default:
					if drop != nil {
						drop()
					}
				}
			}
			m.mu.RUnlock()
		}
	}
	m.mu.Lock()
	m.cancel()
	m.closeSubscribersLocked()
	m.mu.Unlock()
	m.stopErr = m.reader.Stop()
	for range raw {
		discarded++
	}
	if discarded > 0 && m.onDiscard != nil {
		m.onDiscard(discarded)
	}
}

func observeFlowEvent(raw RawFlowEvent, bootTime, observedAt time.Time, observedNS int64) FlowEvent {
	// Sample the wall and monotonic clocks together. The difference between
	// two monotonic readings preserves time spent waiting in the ring or in
	// the reader channel, and CLOCK_MONOTONIC excludes suspend like BPF ktime.
	if observedNS > 0 && raw.TimestampNs <= uint64(observedNS) { // #nosec G115 -- observedNS is positive
		bootTime = observedAt.Add(-time.Duration(observedNS))
	}
	event := raw.ToFlowEvent(bootTime)
	event.ObservedAt = observedAt
	return event
}

func (m *Monitor) closeSubscribersLocked() {
	for ch := range m.subscribers {
		close(ch)
	}
	m.subscribers = nil
}

// getBootTime anchors records from readers without a per-record clock sample.
func getBootTime() time.Time {
	return time.Now().Add(-time.Duration(uptimeNsFunc()))
}

var uptimeNsFunc = func() int64 { return 0 }
