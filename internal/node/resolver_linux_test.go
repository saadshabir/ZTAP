//go:build linux

package node

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestNewK8sSubjectResolver_LinuxDefaults(t *testing.T) {
	resolver := NewResolver("")
	if resolver.cgroupRoot != "/sys/fs/cgroup" {
		t.Fatalf("expected default cgroup root, got %s", resolver.cgroupRoot)
	}

	resolver = NewResolver("/custom/cgroup")
	if resolver.cgroupRoot != "/custom/cgroup" {
		t.Fatalf("expected custom cgroup root, got %s", resolver.cgroupRoot)
	}
}

func TestCgroupFilesystemIdentityRejectsNonDirectory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "not-a-cgroup")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatalf("create non-directory cgroup path: %v", err)
	}
	if _, err := cgroupFilesystemIdentityForPath(path); err == nil || !strings.Contains(err.Error(), "not a directory") {
		t.Fatalf("cgroupFilesystemIdentityForPath accepted non-directory path: %v", err)
	}
}

func TestResolverDropsInactiveCacheEntries(t *testing.T) {
	r := NewResolver(t.TempDir())
	key := cgroupCacheKey{containerID: "old"}
	r.cgroupCache[key] = cachedPodCgroup{}
	r.runningObservedAt[key] = time.Now()
	if _, err := r.BuildResolutionSnapshot("node-a", &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "node-a"}}, nil, nil); err != nil {
		t.Fatal(err)
	}
	if len(r.cgroupCache) != 0 || len(r.runningObservedAt) != 0 {
		t.Fatal("retained inactive container")
	}
}
