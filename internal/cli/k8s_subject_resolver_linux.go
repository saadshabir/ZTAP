//go:build linux

package cli

import (
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	corev1 "k8s.io/api/core/v1"

	"github.com/saadshabir/ZTAP/internal/enforcer"
	"github.com/saadshabir/ZTAP/internal/policy"
)

type k8sSubjectResolver struct {
	cgroupRoot                  string
	mu                          sync.RWMutex
	cgroupPath                  map[uint64]string
	workloadIdentities          map[uint64]enforcer.WorkloadIdentity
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
	value    resolvedPodCgroup
	identity cgroupFilesystemIdentity
}

func newK8sSubjectResolver(cgroupRoot string) *k8sSubjectResolver {
	cgroupRoot = strings.TrimSpace(cgroupRoot)
	if cgroupRoot == "" {
		cgroupRoot = "/sys/fs/cgroup"
	}
	return &k8sSubjectResolver{
		cgroupRoot:        cgroupRoot,
		cgroupPath:        make(map[uint64]string),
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

func cgroupIDFromPath(path string) (uint64, error) {
	identity, err := cgroupFilesystemIdentityForPath(path)
	if err != nil {
		return 0, err
	}
	return identity.inode, nil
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
	staticPodConfigSource = "kubernetes.io/config.source"
	staticPodConfigHash   = "kubernetes.io/config.hash"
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
	source := pod.Annotations[staticPodConfigSource]
	if (source != "file" && source != "http") || pod.Annotations[staticPodConfigHash] != mirror {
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
	var lastErr error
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
		path, err := resolveCgroupPathUnderRoot(cgroupRoot, path)
		if err != nil {
			lastErr = err
			continue
		}
		info, err := os.Stat(path)
		if err != nil {
			lastErr = err
			continue
		}
		if !info.IsDir() {
			lastErr = errors.New("containerd systemd cgroup is not a directory")
			continue
		}
		return path, nil
	}
	return "", fmt.Errorf("locate exact containerd systemd cgroup: %w", lastErr)
}

func resolveCgroupPathUnderRoot(root, target string) (string, error) {
	if !filepath.IsAbs(root) || !filepath.IsAbs(target) {
		return "", errors.New("cgroup root and target must be absolute")
	}
	resolvedRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return "", fmt.Errorf("resolve cgroup root: %w", err)
	}
	resolvedTarget, err := filepath.EvalSymlinks(target)
	if err != nil {
		return "", err
	}
	relative, err := filepath.Rel(resolvedRoot, resolvedTarget)
	if err != nil || relative == "." || relative == ".." || filepath.IsAbs(relative) ||
		(len(relative) >= 3 && relative[:3] == ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("resolved cgroup path %q is outside root %q", resolvedTarget, resolvedRoot)
	}
	return filepath.Clean(resolvedTarget), nil
}

func (r *k8sSubjectResolver) resolvePodCgroupsCached(pod *corev1.Pod, observedAt time.Time, active map[cgroupCacheKey]struct{}) ([]resolvedPodCgroup, policy.CgroupResolutionFailure) {
	containerIDs, failure := extractRunningContainerdIDs(pod)
	if len(containerIDs) == 0 {
		return nil, failure
	}
	runtimeUID, err := podRuntimeUID(pod)
	if err != nil {
		return nil, policy.CgroupResolutionFailureNotFound
	}
	cgroups := make([]resolvedPodCgroup, 0, len(containerIDs))
	seen := make(map[uint64]struct{})
	qos := pod.Status.QOSClass
	if qos == "" {
		qos = corev1.PodQOSBurstable
	}
	for _, containerID := range containerIDs {
		key := cgroupCacheKey{containerID: containerID, runtimeUID: runtimeUID, qos: qos}
		active[key] = struct{}{}
		r.observeRunningContainer(key, observedAt)
		if cached, ok := r.cachedCgroup(key); ok {
			identity, err := cgroupFilesystemIdentityForPath(cached.value.Path)
			if err == nil && identity == cached.identity {
				if _, duplicate := seen[cached.value.ID]; !duplicate {
					seen[cached.value.ID] = struct{}{}
					cgroups = append(cgroups, cached.value)
				}
				continue
			}
			r.deleteCachedCgroup(key)
		}

		path, err := findContainerCgroupPath(r.cgroupRoot, key)
		if err != nil {
			if failure == policy.CgroupResolutionFailureNone {
				failure = policy.CgroupResolutionFailureNotFound
			}
			continue
		}
		identity, err := cgroupFilesystemIdentityForPath(path)
		if err != nil {
			if failure == policy.CgroupResolutionFailureNone {
				failure = policy.CgroupResolutionFailureNotFound
			}
			continue
		}
		value := resolvedPodCgroup{ID: identity.inode, Path: filepath.Clean(path)}
		r.cacheCgroup(key, cachedPodCgroup{value: value, identity: identity})
		if _, duplicate := seen[value.ID]; duplicate {
			continue
		}
		seen[value.ID] = struct{}{}
		cgroups = append(cgroups, value)
	}
	sort.Slice(cgroups, func(i, j int) bool { return cgroups[i].ID < cgroups[j].ID })
	return cgroups, failure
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

func (r *k8sSubjectResolver) observeRunningContainer(key cgroupCacheKey, observedAt time.Time) {
	if key.containerID == "" || observedAt.IsZero() {
		return
	}
	r.mu.Lock()
	if r.runningObservedAt == nil {
		r.runningObservedAt = make(map[cgroupCacheKey]time.Time)
	}
	if _, exists := r.runningObservedAt[key]; !exists {
		r.runningObservedAt[key] = observedAt
	}
	r.mu.Unlock()
}

func (r *k8sSubjectResolver) pruneRunningObservations(active map[cgroupCacheKey]struct{}) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for key := range r.runningObservedAt {
		if _, exists := active[key]; !exists {
			delete(r.runningObservedAt, key)
		}
	}
}

func (r *k8sSubjectResolver) setUnresolvedRunning(count int) {
	if count < 0 {
		count = 0
	}
	r.mu.Lock()
	r.unresolvedRunningContainers = count
	r.mu.Unlock()
}

func (r *k8sSubjectResolver) cachedCgroup(key cgroupCacheKey) (cachedPodCgroup, bool) {
	r.mu.RLock()
	value, ok := r.cgroupCache[key]
	r.mu.RUnlock()
	return value, ok
}

func (r *k8sSubjectResolver) cacheCgroup(key cgroupCacheKey, value cachedPodCgroup) {
	r.mu.Lock()
	if r.cgroupCache == nil {
		r.cgroupCache = make(map[cgroupCacheKey]cachedPodCgroup)
	}
	r.cgroupCache[key] = value
	r.mu.Unlock()
}

func (r *k8sSubjectResolver) deleteCachedCgroup(key cgroupCacheKey) {
	r.mu.Lock()
	delete(r.cgroupCache, key)
	r.mu.Unlock()
}
