// Command phase5verify records and validates the environment and raw evidence
// emitted by the Linux Phase 5 performance harness. It checks the documented
// fixture shape, provenance, sample counts, measurement validity, budgets, and
// accounting invariants; it does not manufacture or reinterpret measurements.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/saadshabir/ZTAP/internal/measurement"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "record-environment" {
		if err := recordEnvironmentCommand(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "phase5verify: record environment: %v\n", err)
			os.Exit(1)
		}
		return
	}

	directory := flag.String("dir", "dist", "directory containing Phase 5 JSON evidence")
	expectedRunID := flag.String("run-id", "", "expected run ID shared by the Phase 5 artifacts")
	environmentPath := flag.String("environment", "", "optional phase5-environment.txt path to validate")
	expectedEBPFAttempt := flag.String("ebpf-run-attempt", "", "expected attempt of the trusted Migration CI eBPF job")
	expectedMigrationRunID := flag.String("migration-ci-run-id", "", "expected trusted Migration CI workflow run ID")
	expectedCommit := flag.String("commit", "", "expected source commit for measurements, environment and executable evidence")
	expectedRef := flag.String("ref", "", "expected workflow ref recorded in the environment file")
	expectedWorkflowRunID := flag.String("workflow-run-id", "", "expected workflow run ID recorded in the environment file")
	expectedWorkflowEvent := flag.String("workflow-event", "", "expected workflow event recorded in the environment file")
	expectedWorkflowPath := flag.String("workflow-path", "", "expected workflow path recorded in the environment file")
	expectedMigrationBranch := flag.String("migration-ci-branch", "", "expected trusted Migration CI branch recorded in the environment file")
	expectedEnvironmentArch := flag.String("environment-arch", "", "expected environment GOARCH")
	hostedEBPFDirectory := flag.String("hosted-ebpf-dir", "", "optional directory containing trusted hosted eBPF evidence")
	hostedCapabilityDirectory := flag.String("hosted-capability-dir", "", "optional directory containing trusted hosted capability-agent evidence")
	restartDirectory := flag.String("restart-dir", "", "verify only a version-2 deployed restart, guard, and uninstall evidence bundle")
	current := flag.Bool("current", false, "require versioned measurements and, when supplied, previous-binary hosted evidence")
	flag.Parse()
	if *current && !revisionPattern.MatchString(*expectedCommit) {
		fmt.Fprintln(os.Stderr, "phase5verify: --current requires --commit with a full revision")
		os.Exit(1)
	}
	if *restartDirectory != "" {
		path := filepath.Join(*restartDirectory, "rolling-fail-open-evidence.txt")
		if err := verifyRestartEvidence(path, *expectedCommit); err != nil {
			fmt.Fprintf(os.Stderr, "phase5verify: restart evidence: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("validated restart evidence in %s\n", *restartDirectory)
		return
	}
	revision, err := verifyMeasurements(*directory, *expectedRunID, *expectedCommit, *current)
	if err != nil {
		fmt.Fprintf(os.Stderr, "phase5verify: %v\n", err)
		os.Exit(1)
	}
	if strings.TrimSpace(*environmentPath) != "" {
		if err := verifyEnvironmentFileForContext(*environmentPath, environmentContext{
			RunID: *expectedRunID, MigrationRunID: *expectedMigrationRunID,
			Commit: *expectedCommit, Ref: *expectedRef, WorkflowRunID: *expectedWorkflowRunID,
			WorkflowEvent: *expectedWorkflowEvent, WorkflowPath: *expectedWorkflowPath,
			MigrationBranch: *expectedMigrationBranch, Arch: *expectedEnvironmentArch,
		}); err != nil {
			fmt.Fprintf(os.Stderr, "phase5verify: environment: %v\n", err)
			os.Exit(1)
		}
		if err := verifyEnvironmentMatchesEvidence(*environmentPath, *directory); err != nil {
			fmt.Fprintf(os.Stderr, "phase5verify: environment provenance: %v\n", err)
			os.Exit(1)
		}
	}
	if strings.TrimSpace(*hostedEBPFDirectory) != "" || strings.TrimSpace(*hostedCapabilityDirectory) != "" {
		if strings.TrimSpace(*hostedEBPFDirectory) == "" || strings.TrimSpace(*hostedCapabilityDirectory) == "" {
			fmt.Fprintln(os.Stderr, "phase5verify: hosted eBPF and capability-agent directories must be supplied together")
			os.Exit(1)
		}
		if err := verifyHostedBundle(*hostedEBPFDirectory, *hostedCapabilityDirectory, hostedSource{revision, *expectedMigrationRunID, *expectedEBPFAttempt}); err != nil {
			fmt.Fprintf(os.Stderr, "phase5verify: hosted evidence: %v\n", err)
			os.Exit(1)
		}
	}
	fmt.Printf("validated Phase 5 evidence in %s\n", *directory)
}

func verifyDirectory(directory, expectedRunID string) error {
	_, err := verifyMeasurements(directory, expectedRunID, "", false)
	return err
}

// The validated header determines which hosted evidence belongs to this run,
// even when --current and --commit were omitted. Legacy records have no revision.
func verifyMeasurements(directory, expectedRunID, commit string, current bool) (string, error) {
	if err := validatePhase5JSONDirectory(directory); err != nil {
		return "", err
	}
	var environments []phase5EvidenceEnvironment
	var kernels []phase5AgentProvenance
	var headers []*measurement.Header
	for _, spec := range phase5JSONArtifactSpecs {
		m, kernel, err := spec.read(filepath.Join(directory, spec.name))
		if err != nil {
			return "", fmt.Errorf("%s: %w", spec.name, err)
		}
		environments = append(environments, phase5EvidenceEnvironment{Artifact: spec.name, RunID: m.RunID, GoVersion: m.GoVersion, GOOS: m.GOOS, GOARCH: m.GOARCH, CPUs: m.CPUs})
		if kernel != "" {
			kernels = append(kernels, phase5AgentProvenance{Artifact: spec.name, KernelRelease: kernel})
		}
		headers = append(headers, m.Measurement)
	}
	revision, err := validateHeaders(commit, headers...)
	if err != nil {
		return "", err
	}
	if current && revision == "" {
		return "", errors.New("expected current measurement headers")
	}
	if err := validateEvidenceSetEnvironment(environments...); err != nil {
		return "", fmt.Errorf("evidence environment: %w", err)
	}
	if actual := environments[0].RunID; strings.TrimSpace(expectedRunID) != "" && actual != expectedRunID {
		return "", fmt.Errorf("evidence run ID %q does not match expected run ID %q", actual, expectedRunID)
	}
	if err := validateAgentKernelReleases(kernels...); err != nil {
		return "", err
	}
	return revision, nil
}

func validatePhase5JSONDirectory(directory string) error {
	info, err := os.Lstat(directory)
	if err != nil {
		return fmt.Errorf("inspect Phase 5 evidence directory %q: %w", directory, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("phase 5 evidence directory %q is a symlink", directory)
	}
	if !info.IsDir() {
		return fmt.Errorf("phase 5 evidence path %q is not a directory", directory)
	}
	expected := make(map[string]struct{}, len(phase5JSONArtifactSpecs))
	for _, spec := range phase5JSONArtifactSpecs {
		expected[spec.name] = struct{}{}
	}
	seen := make(map[string]int, len(expected))
	if err := filepath.WalkDir(directory, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		name := entry.Name()
		lowerName := strings.ToLower(name)
		isPhase5JSON := strings.HasPrefix(lowerName, "phase5-") && strings.HasSuffix(lowerName, ".json")
		if entry.Type()&os.ModeSymlink != 0 {
			if isPhase5JSON {
				return fmt.Errorf("phase 5 JSON artifact %q is a symlink", path)
			}
			return fmt.Errorf("phase 5 evidence tree contains symlink %q", path)
		}
		if entry.IsDir() {
			if isPhase5JSON {
				return fmt.Errorf("phase 5 JSON artifact %q is not a regular file", path)
			}
			return nil
		}
		entryInfo, err := entry.Info()
		if err != nil {
			return fmt.Errorf("inspect Phase 5 evidence entry %q: %w", path, err)
		}
		if !entryInfo.Mode().IsRegular() {
			return fmt.Errorf("phase 5 evidence entry %q is not a regular file", path)
		}
		if !isPhase5JSON {
			return nil
		}
		if _, ok := expected[name]; !ok {
			return fmt.Errorf("unexpected Phase 5 JSON artifact %q", path)
		}
		seen[name]++
		if seen[name] > 1 {
			return fmt.Errorf("phase 5 JSON artifact %q occurs more than once", name)
		}
		return nil
	}); err != nil {
		return fmt.Errorf("walk Phase 5 evidence directory %q: %w", directory, err)
	}
	for _, spec := range phase5JSONArtifactSpecs {
		if seen[spec.name] != 1 {
			return fmt.Errorf("phase 5 JSON artifact %q occurs %d times", spec.name, seen[spec.name])
		}
	}
	return nil
}

func validateEvidenceSetEnvironment(entries ...phase5EvidenceEnvironment) error {
	if len(entries) == 0 {
		return errors.New("evidence environment set is empty")
	}
	baseline := entries[0]
	if strings.TrimSpace(baseline.RunID) == "" {
		return fmt.Errorf("%s has empty run ID", baseline.Artifact)
	}
	for _, entry := range entries[1:] {
		if strings.TrimSpace(entry.RunID) == "" {
			return fmt.Errorf("%s has empty run ID", entry.Artifact)
		}
		if entry.RunID != baseline.RunID || entry.GoVersion != baseline.GoVersion || entry.GOOS != baseline.GOOS || entry.GOARCH != baseline.GOARCH || entry.CPUs != baseline.CPUs {
			return fmt.Errorf("%s provenance differs from %s: run_id=%q/%q Go=%q/%q GOOS=%q/%q GOARCH=%q/%q CPUs=%d/%d",
				entry.Artifact, baseline.Artifact, entry.RunID, baseline.RunID, entry.GoVersion, baseline.GoVersion, entry.GOOS, baseline.GOOS,
				entry.GOARCH, baseline.GOARCH, entry.CPUs, baseline.CPUs)
		}
	}
	return nil
}

func validateAgentKernelReleases(entries ...phase5AgentProvenance) error {
	if len(entries) == 0 {
		return errors.New("agent provenance set is empty")
	}
	baseline := entries[0]
	for _, entry := range entries[1:] {
		if entry.KernelRelease != baseline.KernelRelease {
			return fmt.Errorf("%s kernel release %q differs from %s kernel release %q", entry.Artifact, entry.KernelRelease, baseline.Artifact, baseline.KernelRelease)
		}
	}
	return nil
}
