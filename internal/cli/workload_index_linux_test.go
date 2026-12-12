//go:build linux

package cli

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/saadshabir/ZTAP/internal/enforcer"
)

// A second running container resolving to the same directory must not be
// deduplicated before its runtime identity is checked. Exercise a cache hit
// for the first container and a fresh resolution for the second.
func TestWorkloadSnapshotRejectsConflictingIdentities(t *testing.T) {
	root := t.TempDir()
	r := newK8sSubjectResolver(root)
	scope := func(id string) string {
		return filepath.Join(root, "kubepods.slice", "kubepods-poduid.slice", "cri-containerd-"+id+".scope")
	}
	status := func(id string) corev1.ContainerStatus {
		return corev1.ContainerStatus{ContainerID: "containerd://" + id, State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}}
	}
	a, b := strings.Repeat("a", 64), strings.Repeat("b", 64)
	if err := os.MkdirAll(scope(a), 0o755); err != nil {
		t.Fatal(err)
	}
	node := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "local"}}
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "pod", UID: "uid"}, Spec: corev1.PodSpec{NodeName: node.Name},
		Status: corev1.PodStatus{QOSClass: corev1.PodQOSGuaranteed, ContainerStatuses: []corev1.ContainerStatus{status(a)}}}
	build := func() (enforcer.ResolutionSnapshot, error) {
		return r.buildResolutionSnapshot(node.Name, node, nil, []*corev1.Pod{pod})
	}
	first, err := build()
	if err != nil || len(first.Owners) != 1 {
		t.Fatalf("first snapshot: %+v, %v", first, err)
	}
	id := first.Pods[0].CgroupIDs[0]
	if err := os.Symlink(scope(a), scope(b)); err != nil {
		t.Fatal(err)
	}
	pod.Status.ContainerStatuses = append(pod.Status.ContainerStatuses, status(b))
	if _, err := build(); !errors.Is(err, errRedirectedScope) {
		t.Fatalf("conflict error = %v", err)
	}
	if err := os.Remove(scope(b)); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(scope(b), 0o755); err != nil {
		t.Fatal(err)
	}
	pod.Status.ContainerStatuses = []corev1.ContainerStatus{status(b)}
	next, err := build()
	if err != nil || len(next.Owners) != 1 {
		t.Fatalf("replacement snapshot: %+v, %v", next, err)
	}
	newID := next.Pods[0].CgroupIDs[0]
	if id == newID || next.Owners[newID].ContainerID != b || first.Owners[id].ContainerID != a || len(first.Owners) != 1 {
		t.Fatalf("snapshots mixed owners: %+v, %+v", first.Owners, next.Owners)
	}
}
