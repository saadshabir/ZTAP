package main

import (
	"fmt"
	"strings"

	"github.com/saadshabir/ZTAP/internal/measurement"
)

// Historical records predate mode and fixture identifiers. Only these
// records need the original exact descriptions to distinguish boundaries.
const (
	flowTrafficPattern       = "one alternating allowed/blocked UDP decision per millisecond"
	referenceKernelPathScope = "warm policy-changing engine apply after two warm-ups on pre-created cgroups with existing subject links and no inherited guard"
	flowScope                = "full 250-subject/2,500-rule real-cgroup fixture with one selected subject generating alternating allowed/blocked UDP decisions"
	packetScope              = "full 250-subject/2,500-rule real-cgroup fixture with loopback UDP round trips and TCP transfers from one selected subject, cgroup eBPF detached versus attached"
	activationScope          = "fake-client agent startup through observed activation and shutdown, including 100 ms metrics polling and real engine apply without the inherited guard"
	reconciliationScope      = "actual native agent compile-and-apply reconciliation after synchronized fake informer cache sync; excludes Kubernetes list latency and fixed dirty-event debounce"
	eventScope               = "fake-client policy update through observed active epoch, including debounce and 100 ms metrics polling without the inherited guard"
	podStartScope            = "fake-client Running Pod creation with pre-created cgroup through observed classification and active metrics, including 100 ms polling without the inherited guard"
	restartScope             = "orderly process-owned engine shutdown followed by replacement startup and initial native policy apply; crash and DaemonSet rollout are excluded"
	crashScope               = "SIGKILL of a child process owning the real engine links after applying the full 250-Pod/25-policy/2,500-rule fixture, followed by an allowed UDP sender in one selected cgroup; Kubernetes restart scheduling and DaemonSet rollout are excluded"
	resourceScope            = "dedicated helper process running the native agent with a fake Kubernetes client and the 250-Pod/25-policy/2,500-rule fixture; kernel-map memory is excluded"
)

// Older labels are preserved as historical identifiers only. In particular
// the original direct-apply label overstated what was inside the timer.
var baselineLabels = map[string]string{
	referenceKernelPathScope: "real cgroup creation, eBPF map population, policy flip, and cgroup link attachment",
	activationScope:          "fake Kubernetes informer cache, exact containerd systemd cgroup resolution, native compilation, and real engine apply",
	eventScope:               "synchronized fake Kubernetes informer event, fixed debounce, native compilation, and real engine apply",
	podStartScope:            "new running Pod added to a synchronized fake informer cache with a pre-created exact containerd systemd cgroup; excludes API-server and container-runtime startup",
}

func validateLegacyScope(header *measurement.Header, name, actual, expected string) error {
	if header == nil && actual != expected && (actual == "" || actual != baselineLabels[expected]) {
		return fmt.Errorf("%s = %q, want the exact producer scope %q", name, actual, expected)
	}
	return nil
}

func verifySmokeMarker(path string, current bool) error {
	if current {
		return requireHostedExactLine(path, "smoke_enforcement=passed")
	}
	text, err := readHostedEvidence(path)
	if err != nil {
		return err
	}
	if strings.Contains(text, "smoke_enforcement=") {
		return fmt.Errorf("%s: current smoke result with legacy measurements", path)
	}
	return requireHostedExactLine(path, "capability-only DaemonSet attached and enforced the smoke policy")
}
