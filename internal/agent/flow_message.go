package agent

import "github.com/saadshabir/ZTAP/internal/flow"

type FlowMessage struct {
	Ready bool            `json:"ready,omitempty"`
	Event *flow.FlowEvent `json:"event,omitempty"`
	Error string          `json:"error,omitempty"`
}
