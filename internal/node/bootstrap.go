// Package node manages the host resources shared by the Kubernetes agent,
// bootstrap initializer and administrative commands.
package node

import (
	"context"
	"log/slog"
	"time"

	coreclient "k8s.io/client-go/kubernetes/typed/core/v1"
	"k8s.io/client-go/rest"
)

func RunBootstrap(ctx context.Context, config *rest.Config, name, root, runDir string, stay bool) error {
	client, err := coreclient.NewForConfig(config)
	if err != nil {
		return err
	}
	var interval time.Duration
	if stay {
		interval = 30 * time.Second
	}
	return runNodeBootstrap(ctx, interval, func(ctx context.Context) error {
		return initializeNodeBootstrap(ctx, client, config, name, root, runDir)
	})
}

// A zero interval publishes once. After the first successful publication,
// readers retain the last verified record through transient refresh failures.
func runNodeBootstrap(ctx context.Context, interval time.Duration, publish func(context.Context) error) error {
	if err := publish(ctx); err != nil || interval == 0 {
		return err
	}
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(interval):
			attempt, cancel := context.WithTimeout(ctx, time.Minute)
			err := publish(attempt)
			cancel()
			if err != nil && ctx.Err() == nil {
				slog.Warn("node bootstrap refresh failed", "error", err)
			}
		}
	}
}
