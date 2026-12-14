//go:build linux && integration

package telemetry

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"github.com/saadshabir/ZTAP/internal/flow"
	"github.com/saadshabir/ZTAP/internal/measurement"
	collectorpb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	"google.golang.org/protobuf/proto"
)

// MeasureReplay compares conversion alone with conversion plus a complete
// local OTLP delivery. Never use credentials or endpoints from the host.
func MeasureReplay(t *testing.T, records []flow.RawFlowEvent, samples int) *measurement.ExportSamples {
	t.Helper()
	var received atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
		var request collectorpb.ExportLogsServiceRequest
		if err != nil || proto.Unmarshal(body, &request) != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		for _, resource := range request.ResourceLogs {
			for _, scope := range resource.ScopeLogs {
				received.Add(int64(len(scope.LogRecords)))
			}
		}
		w.Header().Set("Content-Type", protobufMediaType)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	result := &measurement.ExportSamples{Records: len(records)}
	boot := time.Now().Add(-time.Duration(records[0].TimestampNs))
	for range samples {
		reg := prometheus.NewRegistry()
		metrics := RegisterMetrics(reg)
		config := Config{endpoint: server.URL, headers: make(http.Header), client: server.Client(), capacity: DefaultQueueCapacity}
		received.Store(0)
		start := time.Now()
		for i := range records {
			event := records[i].ToFlowEvent(boot)
			if event.PolicyEpoch == 0 {
				t.Fatal("missing policy epoch")
			}
		}
		result.ConvertMS = append(result.ConvertMS, float64(time.Since(start))/float64(time.Millisecond))
		exporter := StartExporter(config, AgentResource{NodeName: "fixture"}, metrics, reg)
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		start = time.Now()
		for i := range records {
			exporter.Enqueue(records[i].ToFlowEvent(boot), PodIdentity{})
		}
		exporter.Close(ctx)
		elapsed := time.Since(start)
		cancel()
		got := received.Load()
		acknowledged, err := checkReplayDelivery(metrics, got, len(records))
		if err != nil {
			t.Fatal(err)
		}
		result.Received = append(result.Received, got)
		result.Acknowledged = append(result.Acknowledged, acknowledged)
		result.ExportMS = append(result.ExportMS, float64(elapsed)/float64(time.Millisecond))
	}
	return result
}

// The receiver can read the last batch even if its response never reaches
// the exporter. Read the terminal outcome after Close joins the worker.
func checkReplayDelivery(metrics *Metrics, received int64, want int) (int64, error) {
	var sample dto.Metric
	if err := metrics.outcomes.WithLabelValues("acknowledged").Write(&sample); err != nil {
		return 0, err
	}
	acknowledged := sample.GetCounter().GetValue()
	if received != int64(want) || acknowledged != float64(want) {
		return 0, fmt.Errorf("OTLP replay received %d and acknowledged %v of %d records", received, acknowledged, want)
	}
	return int64(acknowledged), nil
}
