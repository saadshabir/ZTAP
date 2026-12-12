//go:build !linux

package node

import "errors"

func AcquireFlowReaderLock(string) (func() error, error) {
	return nil, errors.New("flow streaming is supported only on Linux")
}
