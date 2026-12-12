package node

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/saadshabir/ZTAP/internal/policy"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

func TestExtractRunningContainerdIDsIsStrictAndIgnoresCompletedContainers(t *testing.T) {
	validID := strings.Repeat("c", 64)
	pod := &corev1.Pod{Status: corev1.PodStatus{
		InitContainerStatuses: []corev1.ContainerStatus{{
			ContainerID: "docker://" + strings.Repeat("d", 64),
			State:       corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{}},
		}},
		ContainerStatuses: []corev1.ContainerStatus{
			{
				ContainerID: "containerd://" + validID,
				State:       corev1.ContainerState{Running: &corev1.ContainerStateRunning{}},
			},
			{
				ContainerID: "containerd://" + strings.Repeat("e", 64),
				State:       corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{}},
			},
		},
	}}

	ids, failure := extractRunningContainerdIDs(pod)
	if failure != policy.CgroupResolutionFailureNone || !reflect.DeepEqual(ids, []string{validID}) {
		t.Fatalf("IDs=%v failure=%d, want one running containerd ID and no failure", ids, failure)
	}
	pending := &corev1.Pod{Status: corev1.PodStatus{ContainerStatuses: []corev1.ContainerStatus{{
		State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{}},
	}}}}
	if ids, failure := extractRunningContainerdIDs(pending); len(ids) != 0 || failure != policy.CgroupResolutionFailureNone {
		t.Fatalf("pending IDs=%v failure=%d, want no IDs and no failure", ids, failure)
	}
	runningWithoutID := &corev1.Pod{Status: corev1.PodStatus{ContainerStatuses: []corev1.ContainerStatus{{
		State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}},
	}}}}
	if ids, failure := extractRunningContainerdIDs(runningWithoutID); len(ids) != 0 || failure != policy.CgroupResolutionFailureNone {
		t.Fatalf("running without ID: IDs=%v failure=%d, want no IDs and pending/no failure", ids, failure)
	}

	for name, containerID := range map[string]string{
		"docker":     "docker://" + strings.Repeat("a", 64),
		"short":      "containerd://abc123",
		"non-hex":    "containerd://" + strings.Repeat("z", 64),
		"bare ID":    strings.Repeat("a", 64),
		"whitespace": " containerd://" + strings.Repeat("a", 64),
	} {
		t.Run(name, func(t *testing.T) {
			invalid := &corev1.Pod{Status: corev1.PodStatus{ContainerStatuses: []corev1.ContainerStatus{{
				ContainerID: containerID,
				State:       corev1.ContainerState{Running: &corev1.ContainerStateRunning{}},
			}}}}
			ids, failure := extractRunningContainerdIDs(invalid)
			if len(ids) != 0 || failure != policy.CgroupResolutionFailureUnsupportedRuntime {
				t.Fatalf("IDs=%v failure=%d, want unsupported runtime identity", ids, failure)
			}
		})
	}
}

func TestExtractRunningContainerdIDsRejectsNilPod(t *testing.T) {
	ids, failure := extractRunningContainerdIDs(nil)
	if len(ids) != 0 || failure != policy.CgroupResolutionFailureNotFound {
		t.Fatalf("nil pod IDs=%v failure=%d, want no IDs and not-found failure", ids, failure)
	}
	resolver := NewResolver(t.TempDir())
	if cgroups, failure, err := resolver.resolvePodCgroupsCached(nil, time.Now(), nil); err != nil || len(cgroups) != 0 || failure != policy.CgroupResolutionFailureNotFound {
		t.Fatalf("nil pod cgroups=%v failure=%d, want no cgroups and not-found failure", cgroups, failure)
	}
}

func TestFindContainerCgroupPathRequiresExactContainerdSystemdLayout(t *testing.T) {
	cgroupRoot := t.TempDir()
	containerID := strings.Repeat("f", 64)
	podUID := types.UID("2b6a3c84-291d-4c16-9ca1-709384c3a4b2")
	uidToken := strings.ReplaceAll(string(podUID), "-", "_")
	key := cgroupCacheKey{runtimeUID: string(podUID), containerID: containerID, qos: corev1.PodQOSBurstable}

	legacyPaths := []string{
		filepath.Join(cgroupRoot, "kubepods", "burstable", "pod"+uidToken, containerID),
		filepath.Join(
			cgroupRoot,
			"kubepods.slice",
			"kubepods-burstable.slice",
			"kubepods-burstable-pod"+uidToken+".slice",
			"docker-"+containerID+".scope",
		),
	}
	for _, path := range legacyPaths {
		if err := os.MkdirAll(path, 0o755); err != nil {
			t.Fatalf("create unsupported cgroup fixture: %v", err)
		}
	}
	if path, err := findContainerCgroupPath(cgroupRoot, key); err == nil {
		t.Fatalf("findContainerCgroupPath accepted fallback layout %q", path)
	}

	want := filepath.Join(
		cgroupRoot,
		"kubepods.slice",
		"kubepods-burstable.slice",
		"kubepods-burstable-pod"+uidToken+".slice",
		"cri-containerd-"+containerID+".scope",
	)
	if err := os.MkdirAll(want, 0o755); err != nil {
		t.Fatalf("create exact cgroup fixture: %v", err)
	}
	if got, err := findContainerCgroupPath(cgroupRoot, key); err != nil || got != want {
		t.Fatalf("findContainerCgroupPath = %q, %v; want %q", got, err, want)
	}
	if err := os.RemoveAll(want); err != nil {
		t.Fatalf("remove exact cgroup fixture: %v", err)
	}
	kubeletWant := filepath.Join(
		cgroupRoot,
		"kubelet.slice",
		"kubelet-kubepods.slice",
		"kubelet-kubepods-burstable.slice",
		"kubelet-kubepods-burstable-pod"+uidToken+".slice",
		"cri-containerd-"+containerID+".scope",
	)
	if err := os.MkdirAll(kubeletWant, 0o755); err != nil {
		t.Fatalf("create kubelet-scoped exact cgroup fixture: %v", err)
	}
	if got, err := findContainerCgroupPath(cgroupRoot, key); err != nil || got != kubeletWant {
		t.Fatalf("findContainerCgroupPath = %q, %v; want %q", got, err, kubeletWant)
	}
	if err := os.RemoveAll(kubeletWant); err != nil {
		t.Fatalf("remove kubelet-scoped exact cgroup fixture: %v", err)
	}
	outside := t.TempDir()
	if err := os.Symlink(outside, kubeletWant); err != nil {
		t.Fatalf("create outside cgroup symlink: %v", err)
	}
	if got, err := findContainerCgroupPath(cgroupRoot, key); err == nil {
		t.Fatalf("findContainerCgroupPath accepted path outside root %q", got)
	}
}

func TestPodRuntimeUIDRejectsIncompletePodIdentity(t *testing.T) {
	for _, pod := range []*corev1.Pod{nil, {}} {
		if uid, err := podRuntimeUID(pod); err == nil {
			t.Fatalf("podRuntimeUID accepted incomplete Pod identity as %q", uid)
		}
	}
	for _, uid := range []string{"", strings.Repeat("g", 32), "abcd-12345678-abcd-9876-1234567890ab", strings.Repeat("a", 31) + "/"} {
		pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{UID: "api-uid", Annotations: map[string]string{
			StaticPodConfigSource: "http", StaticPodConfigHash: uid, corev1.MirrorPodAnnotationKey: uid,
		}}}
		if got, err := podRuntimeUID(pod); err == nil {
			t.Fatalf("podRuntimeUID accepted malformed static UID %q as %q", uid, got)
		}
	}
}
