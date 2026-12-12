//go:build linux && integration

package node

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func EnsureTestCgroup(t *testing.T, path string) {
	t.Helper()
	if info, err := os.Lstat(path); err == nil {
		if !info.IsDir() {
			t.Fatalf("cgroup path is not a directory: %s", path)
		}
		fd, openErr := phase5CgroupDirectoryFD(path)
		if openErr != nil {
			t.Fatalf("inspect cgroup directory %s without following symlinks: %v", path, openErr)
		}
		_ = unix.Close(fd)
		return
	} else if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("inspect cgroup directory %s: %v", path, err)
	}
	if err := CreateTestCgroupNoFollow(path); err != nil {
		t.Fatalf("create cgroup directory %s: %v", path, err)
	}
	t.Cleanup(func() {
		if err := RemoveTestCgroup(path); err != nil {
			t.Errorf("remove cgroup directory %s: %v", path, err)
		}
	})
}

func CreateTestCgroup(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Lstat(path); err == nil {
		t.Fatalf("reference cgroup path already exists: %s", path)
	} else if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("inspect reference cgroup path %s: %v", path, err)
	}
	if err := CreateTestCgroupNoFollow(path); err != nil {
		t.Fatalf("create reference cgroup %s: %v", path, err)
	}
	t.Cleanup(func() {
		if err := RemoveTestCgroup(path); err != nil {
			t.Errorf("remove reference cgroup %s: %v", path, err)
		}
	})
}

func phase5CgroupDirectoryFD(path string) (int, error) {
	absPath, err := filepath.Abs(path)
	if err != nil {
		return -1, fmt.Errorf("resolve cgroup directory %q: %w", path, err)
	}
	return OpenExistingDirectory(filepath.Clean(absPath), "Phase 5 cgroup")
}

func CreateTestCgroupNoFollow(path string) error {
	absPath, err := filepath.Abs(path)
	if err != nil {
		return fmt.Errorf("resolve cgroup directory %q: %w", path, err)
	}
	absPath = filepath.Clean(absPath)
	name := filepath.Base(absPath)
	if name == "." || name == string(filepath.Separator) {
		return fmt.Errorf("invalid cgroup directory path %q", path)
	}
	parentFD, err := phase5CgroupDirectoryFD(filepath.Dir(absPath))
	if err != nil {
		return err
	}
	defer unix.Close(parentFD)
	if err := unix.Mkdirat(parentFD, name, 0o755); err != nil {
		return fmt.Errorf("create cgroup directory %q: %w", absPath, err)
	}
	return nil
}

func RemoveTestCgroup(path string) error {
	absPath, err := filepath.Abs(path)
	if err != nil {
		return fmt.Errorf("resolve cgroup directory %q: %w", path, err)
	}
	absPath = filepath.Clean(absPath)
	name := filepath.Base(absPath)
	if name == "." || name == string(filepath.Separator) {
		return fmt.Errorf("invalid cgroup directory path %q", path)
	}
	parentFD, err := phase5CgroupDirectoryFD(filepath.Dir(absPath))
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return err
	}
	defer unix.Close(parentFD)
	var info unix.Stat_t
	if err := unix.Fstatat(parentFD, name, &info, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return fmt.Errorf("inspect cgroup directory %q: %w", absPath, err)
	}
	if info.Mode&unix.S_IFMT != unix.S_IFDIR {
		return fmt.Errorf("cgroup path %q is not a directory", absPath)
	}
	if err := unix.Unlinkat(parentFD, name, unix.AT_REMOVEDIR); err != nil && !errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("remove cgroup directory %q: %w", absPath, err)
	}
	return nil
}

func OpenTestCgroupProcs(cgroup string) (*os.File, error) {
	directoryFD, err := phase5CgroupDirectoryFD(cgroup)
	if err != nil {
		return nil, err
	}
	defer unix.Close(directoryFD)
	fd, err := unix.Openat(directoryFD, "cgroup.procs", unix.O_WRONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, fmt.Errorf("open cgroup.procs relative to %q: %w", cgroup, err)
	}
	file := os.NewFile(uintptr(fd), filepath.Join(cgroup, "cgroup.procs"))
	if file == nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("open cgroup.procs relative to %q returned no file handle", cgroup)
	}
	return file, nil
}
