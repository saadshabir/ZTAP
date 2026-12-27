//go:build !linux

package node

import (
	"context"
	"errors"
	"time"

	coreclient "k8s.io/client-go/kubernetes/typed/core/v1"
	"k8s.io/client-go/rest"
)

func initializeNodeBootstrap(context.Context, coreclient.CoreV1Interface, *rest.Config, string, string, string) error {
	return errors.New("node guard initialization requires Linux")
}

func runReadyBootstrap(context.Context, string, func(context.Context) error) error {
	return errors.New("node guard initialization requires Linux")
}

func BootstrapLastSuccess(string) (time.Time, error) {
	return time.Time{}, errors.New("initializer readiness requires Linux")
}
