// Package agent reconciles Kubernetes informer snapshots against a node-local enforcement engine.
package agent

import "net"

// Options describes the node-local resources owned by the
// Kubernetes agent, including its unauthenticated health and metrics listener.
type Options struct {
	Version    string
	NodeName   string
	CgroupRoot string
	BPFFSRoot  string
	RunDir     string
	Listen     string
	DryRun     bool
	// WorkloadGuard requires protected node bootstrap and an exact Pod UID.
	WorkloadGuard         bool
	PodUID                string
	OTLPFlowLogs          bool
	FlowQueueSize         int
	FlowExcludeNamespaces []string

	// StatusListener is used by the Linux integration harness to transfer an
	// already-bound listener into the agent without reopening its address.
	StatusListener net.Listener
}
