//go:build !linux

package agent

import (
	"errors"

	"github.com/saadshabir/ZTAP/internal/flow"
)

func OpenPinnedFlowReader(_ string) (flow.FlowReader, error) {
	return nil, errors.New("real flow streaming is supported only on Linux")
}
