package cli

import (
	"github.com/saadshabir/ZTAP/internal/node"
	"github.com/spf13/cobra"
)

func newNodePreflightCmd() *cobra.Command {
	var cgroupRoot, bpffsRoot string
	cmd := &cobra.Command{
		Use:   "node",
		Short: "Probe Linux kernel, cgroup layout, and eBPF permissions on this node",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return node.Preflight(cmd.OutOrStdout(), cgroupRoot, bpffsRoot)
		},
	}
	cmd.Flags().StringVar(&cgroupRoot, "cgroup-root", "/sys/fs/cgroup", "Mounted host cgroup v2 root")
	cmd.Flags().StringVar(&bpffsRoot, "bpffs-root", "/sys/fs/bpf", "Mounted host bpffs root")
	return cmd
}
