//go:build !linux

package agent

import (
	"context"
	"io"
)

func OpenFlowSocket(context.Context, string) (io.ReadCloser, error) { return nil, nil }
