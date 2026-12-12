//go:build !linux

package node

import (
	"context"
	"errors"
)

func Cleanup(context.Context, string, string) error {
	return errors.New("enforcement cleanup requires Linux")
}
