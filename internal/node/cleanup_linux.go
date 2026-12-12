//go:build linux

package node

import (
	"context"
	"errors"

	"github.com/saadshabir/ZTAP/internal/enforcer"
)

func Cleanup(ctx context.Context, bpffsRoot, runDir string) (resultErr error) {
	if ctx == nil {
		return errors.New("cleanup context is nil")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	unlock, err := AcquireAgentLock(runDir)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, unlock()) }()
	return enforcer.RemoveEnforcement(ctx, bpffsRoot)
}
