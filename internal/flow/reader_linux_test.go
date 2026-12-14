//go:build linux

package flow

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/ringbuf"
)

func TestLinuxReaderAvailabilityFailsClosedWithoutFlowMap(t *testing.T) {
	var nilReader *LinuxReader
	if nilReader.Available() {
		t.Fatal("nil LinuxReader reported availability")
	}
	if (&LinuxReader{}).Available() {
		t.Fatal("zero-value LinuxReader reported availability")
	}
}

func TestLinuxReaderStartRejectsUnavailableZeroValue(t *testing.T) {
	reader := &LinuxReader{}
	if err := reader.Start(t.Context(), make(chan RawFlowEvent)); err == nil {
		t.Fatal("zero-value LinuxReader started without a flow map")
	}
}

func TestLinuxReaderStartRejectsCanceledContextBeforeOpeningFlowMap(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := (&LinuxReader{}).Start(ctx, make(chan RawFlowEvent)); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled LinuxReader start error = %v, want context.Canceled", err)
	}
}

func TestLinuxReaderStartRechecksCancellationAfterWaitingForStateLock(t *testing.T) {
	reader := &LinuxReader{flowMap: &ebpf.Map{}, stopCh: make(chan struct{})}
	reader.mu.Lock()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- reader.Start(ctx, make(chan RawFlowEvent))
	}()
	cancel()
	reader.mu.Unlock()

	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("locked canceled LinuxReader start error = %v, want context.Canceled", err)
		}
	case <-time.After(time.Second):
		t.Fatal("LinuxReader start did not return after lock release")
	}
	reader.mu.Lock()
	defer reader.mu.Unlock()
	if reader.stopCh == nil || reader.ringbuf != nil {
		t.Fatalf("canceled startup created reader state: closed=%t ringbuf=%v", reader.stopCh == nil, reader.ringbuf)
	}
}

type blockingLinuxRingReader struct {
	started chan struct{}
	closed  chan struct{}
	once    sync.Once
}

func (r *blockingLinuxRingReader) ReadInto(record *ringbuf.Record) error {
	select {
	case <-r.started:
	default:
		close(r.started)
	}
	<-r.closed
	return ringbuf.ErrClosed
}

func (r *blockingLinuxRingReader) Close() error {
	r.once.Do(func() { close(r.closed) })
	return nil
}

func TestLinuxReaderContextCancellationClosesBlockedRingReader(t *testing.T) {
	ringReader := &blockingLinuxRingReader{
		started: make(chan struct{}),
		closed:  make(chan struct{}),
	}
	reader := &LinuxReader{
		flowMap: &ebpf.Map{},
		stopCh:  make(chan struct{}),
		newReader: func(*ebpf.Map) (linuxRingReader, error) {
			return ringReader, nil
		},
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- reader.Start(ctx, make(chan RawFlowEvent))
	}()
	select {
	case <-ringReader.started:
	case <-time.After(time.Second):
		t.Fatal("LinuxReader did not enter the blocking ring read")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("LinuxReader cancellation error = %v, want context.Canceled", err)
		}
	case <-time.After(time.Second):
		t.Fatal("LinuxReader did not stop after context cancellation")
	}
	select {
	case <-ringReader.closed:
	default:
		t.Fatal("context cancellation did not close the ring reader")
	}
	if reader.Available() || reader.Start(t.Context(), make(chan RawFlowEvent)) == nil {
		t.Fatal("reused a canceled ring reader")
	}
}

type sampleRingReader struct{ records [][]byte }

func (r *sampleRingReader) ReadInto(record *ringbuf.Record) error {
	if len(r.records) == 0 {
		return ringbuf.ErrClosed
	}
	sample := r.records[0]
	r.records = r.records[1:]
	record.RawSample = append(record.RawSample[:0], sample...)
	return nil
}

func (*sampleRingReader) Close() error { return nil }

func TestLinuxReaderDistinguishesDecodeAndChannelLoss(t *testing.T) {
	valid := make([]byte, engineRawEventSize)
	valid[65] = engineEventSchema
	ring := &sampleRingReader{records: [][]byte{nil, valid, valid}}
	reader := &LinuxReader{
		flowMap: &ebpf.Map{}, stopCh: make(chan struct{}),
		newReader: func(*ebpf.Map) (linuxRingReader, error) { return ring, nil },
	}
	var reasons []string
	reader.SetDropObserver(func(reason string) { reasons = append(reasons, reason) })
	events := make(chan RawFlowEvent, 1)
	if err := reader.Start(t.Context(), events); !errors.Is(err, ringbuf.ErrClosed) {
		t.Fatalf("ring exhaustion returned %v", err)
	}
	if len(events) != 1 || !slices.Equal(reasons, []string{"decode", "reader_full"}) {
		t.Fatalf("delivered=%d, losses=%v", len(events), reasons)
	}
}
