package cli

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	coreclient "k8s.io/client-go/kubernetes/typed/core/v1"
)

const nodeBootstrapRefreshInterval = 30 * time.Second

func newNodeInitCmd() *cobra.Command {
	var node, root, runDir, kubeconfig string
	var stay bool
	c := &cobra.Command{Use: "node-init", Short: "Prepare authenticated node bootstrap for the workload guard", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if node == "" {
				return errors.New("--node-name is required")
			}
			config, err := loadAgentConfig(kubeconfig)
			if err != nil {
				return err
			}
			client, err := coreclient.NewForConfig(config)
			if err != nil {
				return err
			}
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			var interval time.Duration
			if stay {
				interval = nodeBootstrapRefreshInterval
			}
			return runNodeBootstrap(ctx, interval, func(ctx context.Context) error {
				return initializeNodeBootstrap(ctx, &nativeClients{core: client}, config, node, root, runDir)
			})
		},
	}
	c.Flags().StringVar(&node, "node-name", "", "Kubernetes node name (required)")
	c.Flags().StringVar(&root, "cgroup-root", "/sys/fs/cgroup", "Mounted cgroup v2 root")
	c.Flags().StringVar(&runDir, "run-dir", "/run/ztap", "Protected node bootstrap directory")
	c.Flags().StringVar(&kubeconfig, "kubeconfig", "", "Kubeconfig; empty uses in-cluster credentials")
	c.Flags().BoolVar(&stay, "stay", false, "Keep refreshing authenticated node bootstrap state")
	return c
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
