package cli

import (
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/saadshabir/ZTAP/internal/node"
	"github.com/spf13/cobra"
)

func newNodeInitCmd() *cobra.Command {
	var name, root, runDir, kubeconfig string
	var stay, checkReady bool
	c := &cobra.Command{Use: "node-init", Short: "Prepare authenticated node bootstrap for the workload guard", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if checkReady {
				last, err := node.BootstrapLastSuccess(runDir)
				if err != nil {
					return err
				}
				_, err = fmt.Fprintln(cmd.OutOrStdout(), last.UTC().Format(time.RFC3339Nano))
				return err
			}
			if name == "" {
				return errors.New("--node-name is required")
			}
			config, err := loadAgentConfig(kubeconfig)
			if err != nil {
				return err
			}
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			return node.RunBootstrap(ctx, config, name, root, runDir, stay)
		},
	}
	c.Flags().StringVar(&name, "node-name", "", "Kubernetes node name (required)")
	c.Flags().StringVar(&root, "cgroup-root", "/sys/fs/cgroup", "Mounted cgroup v2 root")
	c.Flags().StringVar(&runDir, "run-dir", "/run/ztap", "Protected node bootstrap directory")
	c.Flags().StringVar(&kubeconfig, "kubeconfig", "", "Kubeconfig; empty uses in-cluster credentials")
	c.Flags().BoolVar(&checkReady, "check-ready", false, "Check the running initializer in this container and print its last successful publication time")
	c.Flags().BoolVar(&stay, "stay", false, "Keep refreshing authenticated node bootstrap state")
	return c
}
