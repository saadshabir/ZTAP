//go:build !linux

package node

import (
	"context"
	"errors"
)

func InstallBootGuard(context.Context, string, string, string) error {
	return errors.New("node boot guard requires Linux")
}

func VerifyBootGuardKubelet(context.Context, string) error {
	return errors.New("node boot guard requires Linux")
}
