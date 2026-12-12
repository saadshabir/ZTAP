//go:build !linux

package node

import (
	"context"
	"errors"

	coreclient "k8s.io/client-go/kubernetes/typed/core/v1"
	"k8s.io/client-go/rest"
)

func initializeNodeBootstrap(context.Context, coreclient.CoreV1Interface, *rest.Config, string, string, string) error {
	return errors.New("node guard initialization requires Linux")
}
