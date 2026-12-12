//go:build !linux

package agent

import (
	"context"
	"errors"
)

func Run(context.Context, Client, Options) error {
	return errors.New("the native Kubernetes node agent requires Linux")
}
