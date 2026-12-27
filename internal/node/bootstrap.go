// Package node manages the host resources shared by the Kubernetes agent,
// bootstrap initializer and administrative commands.
package node

import (
	"context"
	"log/slog"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	coreclient "k8s.io/client-go/kubernetes/typed/core/v1"
	"k8s.io/client-go/rest"
)

func RunBootstrap(ctx context.Context, config *rest.Config, name, root, runDir string, stay bool) error {
	client, err := coreclient.NewForConfig(config)
	if err != nil {
		return err
	}
	publish := func(attempt context.Context) error {
		return initializeNodeBootstrap(attempt, client, config, name, root, runDir)
	}
	if !stay {
		return runNodeBootstrap(ctx, 0, publish)
	}
	return runReadyBootstrap(ctx, runDir, publish)
}

func listBootstrapPods(ctx context.Context, client coreclient.CoreV1Interface, nodeName string) (*corev1.PodList, error) {
	// The initializer itself can still be Pending. Keep all phases and verify
	// node placement, host networking and runtime identity locally as well.
	selector := fields.AndSelectors(
		fields.OneTermEqualSelector("spec.nodeName", nodeName),
		fields.OneTermEqualSelector("spec.hostNetwork", "true"),
	)
	return client.Pods(metav1.NamespaceAll).List(ctx, metav1.ListOptions{FieldSelector: selector.String()})
}

// A zero interval publishes once. After the first successful publication,
// readers retain the last verified record through transient refresh failures.
func runNodeBootstrap(ctx context.Context, interval time.Duration, publish func(context.Context) error) error {
	attempt := func() error {
		bounded, cancel := context.WithTimeout(ctx, time.Minute)
		defer cancel()
		return publish(bounded)
	}
	if err := attempt(); err != nil || interval == 0 {
		return err
	}
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(interval):
			if err := attempt(); err != nil && ctx.Err() == nil {
				slog.Warn("node bootstrap refresh failed", "error", err)
			}
		}
	}
}
