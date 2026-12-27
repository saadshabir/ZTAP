package node

import (
	"context"
	"errors"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

const readyLockName = "bootstrap-ready.lock"

// The shipped container runs /ztap as PID 1 in its own PID namespace.
// A process-owned record lock disappears even on SIGKILL. Unlike a marker
// file, or a lock held by a different Pod, it cannot outlive this publisher.
func runReadyBootstrap(ctx context.Context, runDir string, publish func(context.Context) error) error {
	file, _, err := openZTAPLock(runDir, readyLockName, "initializer readiness")
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	return runNodeBootstrap(ctx, 30*time.Second, func(attempt context.Context) error {
		if err := publish(attempt); err != nil {
			return err
		}
		return markBootstrapReady(file)
	})
}

func markBootstrapReady(file *os.File) error {
	lock := unix.Flock_t{Type: unix.F_WRLCK}
	if err := unix.FcntlFlock(file.Fd(), unix.F_SETLK, &lock); err != nil {
		return err
	}
	// Update mtime only on successful publication, including refreshes.
	_, err := file.WriteAt([]byte{1}, 0)
	return err
}

func BootstrapLastSuccess(runDir string) (time.Time, error) {
	return bootstrapLastSuccess(runDir, 1)
}

func bootstrapLastSuccess(runDir string, expectedPID int) (time.Time, error) {
	file, _, err := openZTAPLock(runDir, readyLockName, "initializer readiness")
	if err != nil {
		return time.Time{}, err
	}
	defer func() { _ = file.Close() }()
	lock := unix.Flock_t{Type: unix.F_RDLCK}
	if err := unix.FcntlFlock(file.Fd(), unix.F_GETLK, &lock); err != nil {
		return time.Time{}, err
	}
	if lock.Type != unix.F_WRLCK || int(lock.Pid) != expectedPID {
		return time.Time{}, errors.New("this initializer has not published bootstrap state")
	}
	info, err := file.Stat()
	if err != nil {
		return time.Time{}, err
	}
	return info.ModTime(), nil
}
