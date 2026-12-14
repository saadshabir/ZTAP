package node

import (
	"bytes"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestCoverageRequiresOneReadyOwnedPodPerNode(t *testing.T) {
	controller := true
	nodes := make([]corev1.Node, 2)
	nodes[0].Name = "first"
	nodes[1].Name = "tainted"
	nodes[1].Spec.Taints = []corev1.Taint{{Key: "reserved", Effect: corev1.TaintEffectNoSchedule}}
	pod := corev1.Pod{ObjectMeta: metav1.ObjectMeta{OwnerReferences: []metav1.OwnerReference{{UID: "current", Controller: &controller}}},
		Spec: corev1.PodSpec{NodeName: "first"}, Status: corev1.PodStatus{Phase: corev1.PodRunning, Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}}}
	second := pod.DeepCopy()
	second.Spec.NodeName = "tainted"
	check := func(want bool, extra ...corev1.Pod) {
		t.Helper()
		var buf bytes.Buffer
		r := preflightReport{out: &buf}
		checkReadyCoverage(&r, nodes, "ztap-agent", "current", append([]corev1.Pod{pod}, extra...))
		if (r.result() == nil) != want || !strings.Contains(buf.String(), "tainted") {
			t.Fatal(buf.String())
		}
	}
	check(false)
	check(true, *second)
	check(false, *second, *second)
	stale := second.DeepCopy()
	stale.OwnerReferences[0].UID = "old"
	check(false, *stale)
	terminating := second.DeepCopy()
	now := metav1.Now()
	terminating.DeletionTimestamp = &now
	check(false, *terminating)
	second.Status.Conditions[0].Status = corev1.ConditionFalse
	check(false, *second)
}
