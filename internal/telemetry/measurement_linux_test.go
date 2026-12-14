//go:build linux && integration

package telemetry

import (
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/saadshabir/ZTAP/internal/flow"
)

func TestReplayChecksBothEndsOfDelivery(t *testing.T) {
	records := make([]flow.RawFlowEvent, 1024)
	for i := range records {
		records[i].PolicyEpoch = 1
	}
	got := MeasureReplay(t, records, 3)
	want := []int64{1024, 1024, 1024}
	if !slices.Equal(got.Received, want) || !slices.Equal(got.Acknowledged, want) {
		t.Fatalf("unexpected replay totals: %+v", got)
	}
}

func TestReplayRejectsReceiptWithoutAcknowledgement(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.Copy(io.Discard, r.Body); err != nil {
			t.Error(err)
		}
		w.Header().Set("Content-Type", protobufMediaType)
		_, _ = w.Write([]byte{0xff}) // Malformed success response.
	}))
	defer server.Close()
	exporter, metrics := testExporter(server, 1)
	exporter.Enqueue(flow.FlowEvent{}, PodIdentity{})
	exporter.Close(t.Context())
	requireCounter(t, metrics, "unknown", 1)
	if _, err := checkReplayDelivery(metrics, 1, 1); err == nil {
		t.Fatal("accepted an unacknowledged batch")
	}
}
