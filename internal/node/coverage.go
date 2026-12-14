package node

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	appsclient "k8s.io/client-go/kubernetes/typed/apps/v1"
	coreclient "k8s.io/client-go/kubernetes/typed/core/v1"
	"k8s.io/client-go/rest"
)

// VerifyCoverage checks the shipped installation against Node inventory,
// independently of the scheduler's DaemonSet desired counts.
func VerifyCoverage(ctx context.Context, out io.Writer, config *rest.Config) error {
	config = rest.CopyConfig(config)
	config.Timeout = 15 * time.Second
	core, err := coreclient.NewForConfig(config)
	if err != nil {
		return err
	}
	apps, err := appsclient.NewForConfig(config)
	if err != nil {
		return err
	}
	const ns = "ztap-system"
	nodes, err := core.Nodes().List(ctx, metav1.ListOptions{LabelSelector: "kubernetes.io/os=linux"})
	if err != nil {
		return err
	}
	if len(nodes.Items) == 0 {
		return errors.New("no intended Linux nodes")
	}
	r := preflightReport{out: out}
	for _, name := range []string{"ztap-node-init", "ztap-agent"} {
		ds, err := apps.DaemonSets(ns).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return err
		}
		if ds.DeletionTimestamp != nil || ds.UID == "" {
			return fmt.Errorf("invalid or terminating DaemonSet %s", name)
		}
		pods, err := core.Pods(ns).List(ctx, metav1.ListOptions{LabelSelector: "app=" + name})
		if err != nil {
			return err
		}
		checkReadyCoverage(&r, nodes.Items, name, ds.UID, pods.Items)
	}
	return r.result()
}

func checkReadyCoverage(r *preflightReport, nodes []corev1.Node, name string, uid types.UID, pods []corev1.Pod) {
	ready := map[string]int{}
	for i := range pods {
		p := &pods[i]
		owner := metav1.GetControllerOf(p)
		if owner == nil || owner.UID != uid || p.DeletionTimestamp != nil || p.Status.Phase != corev1.PodRunning {
			continue
		}
		for _, c := range p.Status.Conditions {
			if c.Type == corev1.PodReady && c.Status == corev1.ConditionTrue {
				ready[p.Spec.NodeName]++
				break
			}
		}
	}
	for _, n := range nodes {
		var err error
		if ready[n.Name] != 1 {
			err = fmt.Errorf("found %d Ready Pods, expected one (check node selectors and tolerations for taints %v)", ready[n.Name], n.Spec.Taints)
		}
		r.check(name+" on "+n.Name, err)
	}
}
