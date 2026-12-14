package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/saadshabir/ZTAP/internal/measurement"
)

func TestMeasurementHeadersBindModeFixtureAndRevision(t *testing.T) {
	revision := strings.Repeat("a", 40)
	headers := make([]*measurement.Header, len(phase5JSONArtifactSpecs))
	for i, spec := range phase5JSONArtifactSpecs {
		headers[i] = &measurement.Header{Version: 1, Revision: revision, Fixture: spec.fixture, Mode: spec.mode}
	}
	for _, expected := range []string{"", revision} {
		if got, err := validateHeaders(expected, headers...); err != nil || got != revision {
			t.Fatalf("hosted revision with --commit=%q: got %q, %v", expected, got, err)
		}
	}
	if _, err := validateHeaders(strings.Repeat("b", 40), headers...); err == nil {
		t.Fatal("accepted wrong commit")
	}
	for _, key := range []string{"version", "revision", "fixture", "mode", "legacy"} {
		h := *headers[1]
		switch key {
		case "version":
			headers[1].Version++
		case "revision":
			headers[1].Revision = strings.Repeat("b", 40)
		case "fixture":
			headers[1].Fixture = "continuity-v1"
		case "mode":
			headers[1].Mode = headers[0].Mode
		case "legacy":
			headers[1] = nil
		}
		if _, err := validateHeaders("", headers...); err == nil {
			t.Fatalf("accepted mismatched %s", key)
		}
		headers[1] = &h
	}
	clear(headers)
	if got, err := validateHeaders(revision, headers...); err != nil || got != "" {
		t.Fatalf("legacy headers acquired an executable revision: %q, %v", got, err)
	}
}

func TestCurrentRecordUsesModeWithoutProse(t *testing.T) {
	e := validPacketEvidence()
	e.Guarded = &measurement.GuardPacketSamples{Latency: []float64{1, 2, 3}, TCP: []float64{4, 5, 6}}
	e.Measurement = &measurement.Header{Version: 1, Mode: "packet-detached-attached", Revision: strings.Repeat("a", 40), Fixture: "reference-v1"}
	e.Scope = ""
	data, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateRequiredJSONFields(data, &packetEvidence{}); err != nil {
		t.Fatal(err)
	}
	if err := validatePacket(e); err != nil {
		t.Fatal(err)
	}
	e.Scope = "edited label"
	if err := validatePacket(e); err != nil {
		t.Fatal(err)
	}
}

func TestUpgradeEvidenceRequiresDistinctRevisions(t *testing.T) {
	d := t.TempDir()
	current := strings.Repeat("a", 40)
	e := upgradeEvidence{Schema: 3, Original: "new", Compatible: "old", Rollback: true, Current: current, Previous: previousAgentRevision}
	verify := func() error {
		data, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "rolling-compatible-upgrade.json"), data, 0600); err != nil {
			t.Fatal(err)
		}
		return verifyUpgrade(d, current)
	}
	if err := verify(); err != nil {
		t.Fatal(err)
	}
	e.Previous = strings.Repeat("b", 40)
	if verify() == nil {
		t.Fatal("accepted an unrelated previous executable")
	}
	e.Previous = previousAgentRevision
	e.Current = strings.Repeat("c", 40)
	if verify() == nil {
		t.Fatal("accepted the wrong candidate")
	}
	e.Current = previousAgentRevision
	if err := verify(); err == nil {
		t.Fatal("accepted rollback to the same revision")
	}
	if verifyUpgrade(d, "") == nil {
		t.Fatal("accepted the same revision without an explicit commit")
	}
	e.Current = current
	e.Previous = current
	if verify() == nil {
		t.Fatal("accepted same binary revision")
	}
	e.Schema = 2
	e.Current, e.Previous = "", ""
	if verify() == nil {
		t.Fatal("accepted image-only evidence as executable proof")
	}
	if err := verifyUpgrade(d, ""); err != nil {
		t.Fatalf("historical upgrade: %v", err)
	}
}

func TestCurrentReplayRequiresAllReceipts(t *testing.T) {
	e := flowEvidence{Metadata: referenceMetadata(), RequestedRate: flowRate, DurationSeconds: flowSeconds, Decisions: 60000, DeliveredEvents: 60000, AccountingTotal: 60000, AccountingBalanced: true,
		Replay: &measurement.ExportSamples{Records: 1024, Received: []int64{1024, 1024, 1024}, Acknowledged: []int64{1024, 1024, 1024}, ConvertMS: []float64{1, 2, 3}, ExportMS: []float64{4, 5, 6}}}
	e.Measurement = &measurement.Header{Version: 1, Mode: "flow-accounting", Fixture: "reference-v1", Revision: strings.Repeat("a", 40)}
	if err := validateFlow(e); err != nil {
		t.Fatal(err)
	}
	e.Replay.Received[1]--
	if validateFlow(e) == nil {
		t.Fatal("accepted a lost export record")
	}
	e.Replay.Received[1]++
	for _, counts := range [][]int64{nil, {1024, 1024}, {1024, 1023, 1024}, {1024, 1025, 1024}} {
		e.Replay.Acknowledged = counts
		if validateFlow(e) == nil {
			t.Fatalf("accepted invalid acknowledgements %v", counts)
		}
	}
}

func TestHistoricalEventRemainsInspectable(t *testing.T) {
	var e eventEvidence
	path := filepath.Join("..", "..", "docs", "evidence", "reconciliation-2026-10-10", "after", "phase5-agent-event.json")
	if err := readEvidence(path, &e); err != nil {
		t.Fatal(err)
	}
	if err := validateEvent(e); err != nil {
		t.Fatal(err)
	}
}

func TestGuardTimingFieldsAreRequiredOnlyOnCurrentRecords(t *testing.T) {
	e := referenceEvidence{Metadata: referenceMetadata(), ApplySamplesMS: []float64{1, 2, 3}, MapMemory: referenceMapMemoryEntries(2), MapMemoryHistory: validMapMemoryHistory()}
	e.Measurement = &measurement.Header{Version: 1, Revision: strings.Repeat("a", 40), Mode: "warm-changing-apply", Fixture: "reference-v1"}
	e.Guard = &measurement.GuardSamples{Cold: []float64{10, 11, 12}, Recovery: []float64{4, 5, 6}, Identical: []float64{1, 2, 3}}
	data, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateRequiredJSONFields(data, &e); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"guard", "guarded_recovery_ms", "guarded_cold_install_ms", "guarded_identical_apply_ms"} {
		bad := strings.Replace(string(data), `"`+key+`"`, `"missing"`, 1)
		if validateRequiredJSONFields([]byte(bad), &e) == nil {
			t.Fatalf("accepted missing %s", key)
		}
	}
}
