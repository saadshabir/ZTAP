//go:build linux && integration

package measurement

import (
	"encoding/json"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"
)

// Capture binds each record to the fixture actually measured by its probe.
func Capture(t *testing.T, mode, fixture string, subjects, policies, rules int) Metadata {
	t.Helper()
	run := strings.TrimSpace(os.Getenv("ZTAP_PHASE5_RUN_ID"))
	revision := os.Getenv("ZTAP_PHASE5_REVISION")
	if run == "" || revision == "" {
		t.Fatal("ZTAP_PHASE5_RUN_ID and ZTAP_PHASE5_REVISION are required")
	}
	return Metadata{
		Measurement:  &Header{Version: 1, Revision: revision, Fixture: fixture, Mode: mode},
		TimestampUTC: time.Now().UTC().Format(time.RFC3339Nano), RunID: run,
		GoVersion: runtime.Version(), GOOS: runtime.GOOS, GOARCH: runtime.GOARCH, CPUs: runtime.NumCPU(),
		Subjects: subjects, Policies: policies, Rules: rules,
	}
}

// Emit keeps exclusive, no-follow file creation in the owning harness.
func Emit(t *testing.T, write func(*testing.T, string, []byte), outputEnv string, record interface{ Provenance() Metadata }) {
	t.Helper()
	payload, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%s evidence:\n%s", record.Provenance().Measurement.Mode, payload)
	if path := os.Getenv(outputEnv); path != "" {
		write(t, path, payload)
	}
}
