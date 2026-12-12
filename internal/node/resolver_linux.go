//go:build linux

package node

import (
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/saadshabir/ZTAP/internal/enforcer"
	"github.com/saadshabir/ZTAP/internal/policy"
	corev1 "k8s.io/api/core/v1"
)

// The serial reconciliation loop owns the cache. No engine reads it.
type Resolver struct {
	cgroupRoot                  string
	cgroupCache                 map[cgroupCacheKey]cachedPodCgroup
	runningObservedAt           map[cgroupCacheKey]time.Time
	unresolvedRunningContainers int
}

// cgroupCacheKey ties a container identity to the pod layout used to resolve
// its systemd scope. Including the Pod UID and QoS class prevents a stale
// entry from being reused after a pod is recreated or its cgroup layout
// changes.
type cgroupCacheKey struct {
	containerID string
	runtimeUID  string
	qos         corev1.PodQOSClass
}

type cgroupFilesystemIdentity struct {
	device uint64
	inode  uint64
}

type cachedPodCgroup struct {
	path     string
	identity cgroupFilesystemIdentity
}

func NewResolver(cgroupRoot string) *Resolver {
	cgroupRoot = strings.TrimSpace(cgroupRoot)
	if cgroupRoot == "" {
		cgroupRoot = "/sys/fs/cgroup"
	}
	return &Resolver{
		cgroupRoot:        cgroupRoot,
		cgroupCache:       make(map[cgroupCacheKey]cachedPodCgroup),
		runningObservedAt: make(map[cgroupCacheKey]time.Time),
	}
}

func extractRunningContainerdIDs(pod *corev1.Pod) ([]string, policy.CgroupResolutionFailure) {
	ids := make([]string, 0)
	if pod == nil {
		return ids, policy.CgroupResolutionFailureNotFound
	}
	seen := make(map[string]struct{})
	failure := policy.CgroupResolutionFailureNone
	add := func(status corev1.ContainerStatus) {
		if status.State.Running == nil {
			return
		}
		if strings.TrimSpace(status.ContainerID) == "" {
			// Kubelet can report Running before it publishes the CRI identity.
			// This is pending state, not an unresolved supported-runtime error.
			return
		}
		containerID, err := parseContainerdContainerID(status.ContainerID)
		if err != nil {
			failure = policy.CgroupResolutionFailureUnsupportedRuntime
			return
		}
		if _, ok := seen[containerID]; ok {
			return
		}
		seen[containerID] = struct{}{}
		ids = append(ids, containerID)
	}

	for _, status := range pod.Status.InitContainerStatuses {
		add(status)
	}
	for _, status := range pod.Status.ContainerStatuses {
		add(status)
	}
	for _, status := range pod.Status.EphemeralContainerStatuses {
		add(status)
	}
	sort.Strings(ids)
	return ids, failure
}

func parseContainerdContainerID(raw string) (string, error) {
	runtimeName, containerID, ok := strings.Cut(raw, "://")
	if !ok || runtimeName != "containerd" || len(containerID) != 64 {
		return "", errors.New("container identity must use containerd with a full 64-hex ID")
	}
	if _, err := hex.DecodeString(containerID); err != nil {
		return "", errors.New("container identity must use containerd with a full 64-hex ID")
	}
	return strings.ToLower(containerID), nil
}

func cgroupFilesystemIdentityForPath(path string) (cgroupFilesystemIdentity, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return cgroupFilesystemIdentity{}, err
	}
	if !fi.IsDir() {
		return cgroupFilesystemIdentity{}, fmt.Errorf("cgroup path %q is not a directory", path)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return cgroupFilesystemIdentity{}, fmt.Errorf("unexpected stat type for %s", path)
	}
	return cgroupFilesystemIdentity{device: uint64(st.Dev), inode: uint64(st.Ino)}, nil
}

const (
	StaticPodConfigSource = "kubernetes.io/config.source"
	StaticPodConfigHash   = "kubernetes.io/config.hash"
)

// A static Pod keeps its runtime UID when the API recreates its mirror.
// The cgroup resolver also requires the full running container ID from status.
func podRuntimeUID(pod *corev1.Pod) (string, error) {
	if pod == nil {
		return "", errors.New("pod is required to resolve a container cgroup")
	}
	if strings.TrimSpace(string(pod.UID)) == "" {
		return "", errors.New("pod UID is required to resolve a container cgroup")
	}
	mirror, ok := pod.Annotations[corev1.MirrorPodAnnotationKey]
	if !ok {
		return string(pod.UID), nil
	}
	source := pod.Annotations[StaticPodConfigSource]
	if (source != "file" && source != "http") || pod.Annotations[StaticPodConfigHash] != mirror {
		return "", errors.New("inconsistent authenticated static Pod identity")
	}
	if !validRuntimePodUID(mirror) {
		return "", errors.New("invalid static Pod runtime UID")
	}
	return mirror, nil
}

// Kubelet generates a 32-digit hex UID for a static manifest with no UID.
// An explicit UUID keeps its canonical separators in the mirror annotations.
func validRuntimePodUID(uid string) bool {
	if len(uid) == 36 {
		if uid[8] != '-' || uid[13] != '-' || uid[18] != '-' || uid[23] != '-' {
			return false
		}
		uid = strings.ReplaceAll(uid, "-", "")
	}
	if len(uid) != 32 {
		return false
	}
	_, err := hex.DecodeString(uid)
	return err == nil
}

var errRedirectedScope = errors.New("container cgroup path redirects to a different scope")

func findContainerCgroupPath(cgroupRoot string, key cgroupCacheKey) (string, error) {
	containerID := key.containerID
	if len(containerID) != 64 {
		return "", errors.New("containerd ID must contain exactly 64 hex characters")
	}
	if _, err := hex.DecodeString(containerID); err != nil {
		return "", errors.New("containerd ID must contain exactly 64 hex characters")
	}
	containerID = strings.ToLower(containerID)
	uidToken := strings.ReplaceAll(key.runtimeUID, "-", "_")

	podToken := "pod" + uidToken
	// These are the two supported systemd layouts observed for containerd on
	// Linux. Keep the candidates explicit: do not recursively search the host
	// cgroup tree or guess from shortened container IDs.
	layouts := []struct {
		prefix    []string
		qosPrefix string
	}{
		{prefix: []string{"kubepods.slice"}, qosPrefix: "kubepods"},
		{prefix: []string{"kubelet.slice", "kubelet-kubepods.slice"}, qosPrefix: "kubelet-kubepods"},
	}
	var lastErr, pathErr error
	for _, layout := range layouts {
		var podSlice []string
		switch key.qos {
		case corev1.PodQOSBestEffort:
			podSlice = append(append([]string{}, layout.prefix...), layout.qosPrefix+"-besteffort.slice", layout.qosPrefix+"-besteffort-"+podToken+".slice")
		case corev1.PodQOSGuaranteed:
			podSlice = append(append([]string{}, layout.prefix...), layout.qosPrefix+"-"+podToken+".slice")
		default:
			podSlice = append(append([]string{}, layout.prefix...), layout.qosPrefix+"-burstable.slice", layout.qosPrefix+"-burstable-"+podToken+".slice")
		}
		pathSegments := append([]string{cgroupRoot}, podSlice...)
		path := filepath.Join(append(pathSegments, "cri-containerd-"+containerID+".scope")...)
		if err := validateContainerCgroupPath(cgroupRoot, path); err != nil {
			if errors.Is(err, errRedirectedScope) {
				return "", err
			}
			lastErr = err
			if !errors.Is(err, os.ErrNotExist) {
				pathErr = err
			}
			continue
		}
		info, err := os.Stat(path)
		if err != nil {
			lastErr = err
			if !errors.Is(err, os.ErrNotExist) {
				pathErr = err
			}
			continue
		}
		if !info.IsDir() {
			pathErr = errors.New("containerd systemd cgroup is not a directory")
			continue
		}
		return path, nil
	}
	if pathErr != nil {
		lastErr = pathErr
	}
	return "", fmt.Errorf("locate exact containerd systemd cgroup: %w", lastErr)
}

func validateContainerCgroupPath(root, target string) error {
	if !filepath.IsAbs(root) || !filepath.IsAbs(target) {
		return errors.New("cgroup root and target must be absolute")
	}
	resolvedRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return fmt.Errorf("resolve cgroup root: %w", err)
	}
	resolvedTarget, err := filepath.EvalSymlinks(target)
	if err != nil {
		return err
	}
	// Cache only the exact systemd scope. A symlink to another container
	// would otherwise keep passing stat checks on that container's inode.
	relative, err := filepath.Rel(root, target)
	if err != nil || !filepath.IsLocal(relative) || relative == "." || filepath.Join(resolvedRoot, relative) != resolvedTarget {
		return fmt.Errorf("%w: %q resolves to %q", errRedirectedScope, target, resolvedTarget)
	}
	return nil
}

func (r *Resolver) resolvePodCgroupsCached(pod *corev1.Pod, observedAt time.Time, active map[cgroupCacheKey]struct{}) ([]enforcer.WorkloadIdentity, policy.CgroupResolutionFailure, error) {
	containerIDs, failure := extractRunningContainerdIDs(pod)
	if len(containerIDs) == 0 {
		return nil, failure, nil
	}
	runtimeUID, err := podRuntimeUID(pod)
	if err != nil {
		return nil, policy.CgroupResolutionFailureInvalidIdentity, nil
	}
	cgroups := make([]enforcer.WorkloadIdentity, 0, len(containerIDs))
	qos := pod.Status.QOSClass
	if qos == "" {
		qos = corev1.PodQOSBurstable
	}
	for _, containerID := range containerIDs {
		key := cgroupCacheKey{containerID: containerID, runtimeUID: runtimeUID, qos: qos}
		active[key] = struct{}{}
		if _, ok := r.runningObservedAt[key]; !ok {
			r.runningObservedAt[key] = observedAt
		}
		owner, err := r.resolveContainer(key)
		if errors.Is(err, errRedirectedScope) {
			return nil, failure, err
		}
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				failure = policy.CgroupResolutionFailureInvalidIdentity
			} else if failure == policy.CgroupResolutionFailureNone {
				failure = policy.CgroupResolutionFailureNotFound
			}
			continue
		}
		cgroups = append(cgroups, owner)
	}
	return cgroups, failure, nil
}

func runningContainerWithIDCount(pod *corev1.Pod) int {
	if pod == nil {
		return 0
	}
	count := 0
	countRunning := func(statuses []corev1.ContainerStatus) {
		for _, status := range statuses {
			if status.State.Running != nil && strings.TrimSpace(status.ContainerID) != "" {
				count++
			}
		}
	}
	countRunning(pod.Status.InitContainerStatuses)
	countRunning(pod.Status.ContainerStatuses)
	countRunning(pod.Status.EphemeralContainerStatuses)
	return count
}

// A cache hit saves the layout search only. Check both device and inode
// before constructing an owner from this Pod's current runtime facts.
func (r *Resolver) resolveContainer(key cgroupCacheKey) (enforcer.WorkloadIdentity, error) {
	cached, ok := r.cgroupCache[key]
	if ok {
		current, err := cgroupFilesystemIdentityForPath(cached.path)
		if err != nil || current != cached.identity {
			delete(r.cgroupCache, key)
			ok = false
		}
	}
	if !ok {
		path, err := findContainerCgroupPath(r.cgroupRoot, key)
		if err != nil {
			return enforcer.WorkloadIdentity{}, err
		}
		identity, err := cgroupFilesystemIdentityForPath(path)
		if err != nil {
			return enforcer.WorkloadIdentity{}, err
		}
		cached = cachedPodCgroup{path: path, identity: identity}
		r.cgroupCache[key] = cached
	}
	relative, err := filepath.Rel(r.cgroupRoot, cached.path)
	if err != nil {
		return enforcer.WorkloadIdentity{}, err
	}
	return enforcer.WorkloadIdentity{CgroupID: cached.identity.inode, Device: cached.identity.device,
		Path: relative, PodUID: key.runtimeUID, ContainerID: key.containerID}, nil
}
