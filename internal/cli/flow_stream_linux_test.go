package cli

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/saadshabir/ZTAP/internal/flow"
)

func TestStreamFlowsRejectsCanceledContextBeforeLockOrPinnedMapOpen(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	runDir := filepath.Join(t.TempDir(), "run")
	if err := streamFlows(ctx, flow.FlowFilter{}, "json", runDir, filepath.Join(t.TempDir(), "bpffs")); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled flow command error = %v, want context.Canceled", err)
	}
	if _, err := os.Stat(runDir); !os.IsNotExist(err) {
		t.Fatalf("canceled flow command created run directory or stat failed: %v", err)
	}
}

func TestLongRunDirFallsBackToDirectReader(t *testing.T) {
	runDir := filepath.Join(t.TempDir(), strings.Repeat("d", 128))
	err := streamFlows(t.Context(), flow.FlowFilter{}, "json", runDir, filepath.Join(t.TempDir(), "missing"))
	if err == nil || !strings.Contains(err.Error(), "open live flow stream") {
		t.Fatalf("expected direct reader to attempt opening the missing map, got %v", err)
	}
}

func TestAgentFlowStreamUnexpectedEOF(t *testing.T) {
	stream := io.NopCloser(strings.NewReader("{\"ready\":true}\n"))
	err := streamAgentFlows(t.Context(), stream, flow.FlowFilter{}, "json")
	if err == nil || !strings.Contains(err.Error(), "closed unexpectedly") {
		t.Fatalf("expected unexpected EOF error, got %v", err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	reader, writer := io.Pipe()
	defer func() { _ = writer.Close() }()
	cancel()
	if err := streamAgentFlows(ctx, reader, flow.FlowFilter{}, "json"); err != nil {
		t.Fatalf("caller cancellation returned %v", err)
	}
}

func TestAgentFlowStreamReportsRejection(t *testing.T) {
	stream := io.NopCloser(strings.NewReader(`{"error":"subscriptions are in use"}`))
	if err := streamAgentFlows(t.Context(), stream, flow.FlowFilter{}, "json"); err == nil || !strings.Contains(err.Error(), "subscriptions are in use") {
		t.Fatalf("lost subscription error: %v", err)
	}
}
