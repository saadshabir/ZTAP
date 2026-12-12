package enforcer

import (
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
)

// validateOwners runs after policy validation has established unique,
// nonzero classification IDs. Native snapshots always use the guarded rules.
// Direct, unguarded engine users can supply evidence for live workloads
// losing isolation without enabling inherited classification.
func (c Candidate) validateOwners(guarded bool) error {
	for _, id := range c.Policy.ClassifiedCgroups {
		if _, ok := c.Owners[id]; !ok {
			return fmt.Errorf("classified cgroup %d has no owner", id)
		}
	}
	if guarded && len(c.Owners) != len(c.Policy.ClassifiedCgroups) {
		return errors.New("workload ownership does not match classification")
	}
	for _, subject := range c.Policy.Subjects {
		if _, ok := c.Owners[subject.CgroupID]; !ok {
			return fmt.Errorf("policy subject %d lacks workload ownership or classification", subject.CgroupID)
		}
	}
	for id, owner := range c.Owners {
		if id != owner.CgroupID || owner.Device == 0 || strings.TrimSpace(owner.PodUID) == "" || len(owner.ContainerID) != 64 {
			return fmt.Errorf("incomplete or inconsistent workload identity for cgroup %d", id)
		}
		var container [32]byte
		if _, err := hex.Decode(container[:], []byte(owner.ContainerID)); err != nil {
			return fmt.Errorf("invalid container ID for cgroup %d: %w", id, err)
		}
		if err := owner.validateDurable(); err != nil {
			return fmt.Errorf("cgroup %d: %w", id, err)
		}
	}
	return nil
}

// Keep the persisted format readable even for historical direct-engine
// fixtures without runtime IDs. New candidates require complete identities.
func (o WorkloadIdentity) validateDurable() error {
	if o.CgroupID == 0 || !filepath.IsLocal(o.Path) || o.Path == "." || filepath.Clean(o.Path) != o.Path ||
		strings.ContainsRune(o.Path, 0) || len(o.Path) >= 512 || len(o.PodUID) >= 64 || len(o.ContainerID) > 64 {
		return errors.New("invalid durable workload identity")
	}
	if strings.ContainsRune(o.PodUID, 0) || strings.ContainsRune(o.ContainerID, 0) {
		return errors.New("invalid durable runtime identity")
	}
	return nil
}
