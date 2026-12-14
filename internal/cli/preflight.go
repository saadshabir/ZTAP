package cli

import (
	"fmt"

	"github.com/saadshabir/ZTAP/internal/node"
	"github.com/spf13/cobra"
	"k8s.io/client-go/tools/clientcmd"
)

func newPreflightCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "preflight",
		Short: "Check Kubernetes and node prerequisites before installation",
	}
	cmd.AddCommand(newClusterPreflightCmd(), newNodePreflightCmd())
	return cmd
}

func newClusterPreflightCmd() *cobra.Command {
	var coverage bool
	var kubeconfig, kubeContext string
	cmd := &cobra.Command{
		Use:   "cluster",
		Short: "Audit the Kubernetes API, Linux nodes, live Pods, and installer permissions",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			rules := clientcmd.NewDefaultClientConfigLoadingRules()
			rules.ExplicitPath = kubeconfig
			config, err := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(rules, &clientcmd.ConfigOverrides{
				CurrentContext: kubeContext,
			}).ClientConfig()
			if err != nil {
				return fmt.Errorf("load Kubernetes config: %w", err)
			}
			if coverage {
				return node.VerifyCoverage(cmd.Context(), cmd.OutOrStdout(), config)
			}
			return node.PreflightCluster(cmd.Context(), cmd.OutOrStdout(), config)
		},
	}
	cmd.Flags().BoolVar(&coverage, "verify-coverage", false, "Check installed initializer and agent readiness on every Linux node instead of prerequisites")
	cmd.Flags().StringVar(&kubeconfig, "kubeconfig", "", "Path to kubeconfig (default uses standard kubeconfig loading)")
	cmd.Flags().StringVar(&kubeContext, "context", "", "Kubernetes context (default uses the current context)")
	return cmd
}
