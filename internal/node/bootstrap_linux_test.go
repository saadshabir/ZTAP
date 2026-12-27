//go:build linux

package node

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/saadshabir/ZTAP/internal/enforcer"
)

func TestOversizeBootstrapRefreshKeepsPreviousRecord(t *testing.T) {
	runDir := t.TempDir()
	record := nodeBootstrap{Schema: 1, Node: "node-a"}
	if err := writeNodeBootstrap(runDir, record); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(runDir, nodeBootstrapFile)
	previous, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 4096 {
		containerID := fmt.Sprintf("%064x", i+1)
		uid := fmt.Sprintf("11111111-2222-3333-4444-%012x", i+1)
		record.HostNetwork = append(record.HostNetwork, enforcer.WorkloadIdentity{
			CgroupID: uint64(i + 1), Device: 32, PodUID: uid, ContainerID: containerID,
			Path: filepath.Join("kubepods.slice", "kubepods-pod"+strings.ReplaceAll(uid, "-", "_")+".slice", "cri-containerd-"+containerID+".scope"),
		})
	}
	if err := writeNodeBootstrap(runDir, record); err == nil {
		t.Fatal("published a record larger than the reader accepts")
	}
	current, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(previous, current) {
		t.Fatalf("failed refresh did not preserve previous record: %v", err)
	}
}

func TestNodeBootstrapRejectsUnsafeOrStaleRecordsBeforeRuntimeUse(t *testing.T) {
	boot, err := nodeBootID()
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name         string
		mutate       func(*nodeBootstrap)
		mode         os.FileMode
		suffix, want string
	}{
		{name: "foreign boot", mutate: func(r *nodeBootstrap) { r.Boot = "foreign" }, mode: 0o600, want: "another node, boot, or schema"},
		{name: "foreign node", mutate: func(r *nodeBootstrap) { r.Node = "node-b" }, mode: 0o600, want: "another node, boot, or schema"},
		{name: "schema", mutate: func(r *nodeBootstrap) { r.Schema = 99 }, mode: 0o600, want: "another node, boot, or schema"},
		{name: "unsafe mode", mode: 0o640, want: "unsafe node bootstrap"},
		{name: "trailing record", mode: 0o600, suffix: "{}", want: "trailing data"},
	} {
		t.Run(test.name, func(t *testing.T) {
			runDir := t.TempDir()
			record := nodeBootstrap{Schema: 1, Boot: boot, Node: "node-a", NodeUID: "node-uid", HostNetnsCookie: 1}
			if test.mutate != nil {
				test.mutate(&record)
			}
			data, err := json.Marshal(record)
			if err != nil {
				t.Fatal(err)
			}
			data = append(data, test.suffix...)
			if err := os.WriteFile(filepath.Join(runDir, nodeBootstrapFile), data, test.mode); err != nil {
				t.Fatal(err)
			}
			_, err = LoadGuardBootstrap(runDir, t.TempDir(), "node-a", "11111111-2222-3333-4444-555555555555")
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("unsafe record error=%v; want %s", err, test.want)
			}
		})
	}
}

func TestNodeBootstrapRejectsSymlinkAndHardlink(t *testing.T) {
	for _, hard := range []bool{false, true} {
		t.Run(map[bool]string{false: "symlink", true: "hardlink"}[hard], func(t *testing.T) {
			runDir := t.TempDir()
			target := filepath.Join(t.TempDir(), "foreign-record")
			if err := os.WriteFile(target, []byte("{}"), 0o600); err != nil {
				t.Fatal(err)
			}
			var err error
			if hard {
				err = os.Link(target, filepath.Join(runDir, nodeBootstrapFile))
			} else {
				err = os.Symlink(target, filepath.Join(runDir, nodeBootstrapFile))
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, err := LoadGuardBootstrap(runDir, t.TempDir(), "node-a", "11111111-2222-3333-4444-555555555555"); err == nil {
				t.Fatal("accepted a redirected bootstrap record")
			}
		})
	}
}

func TestBootstrapReadinessRequiresLivePublisher(t *testing.T) {
	if dir := os.Getenv("ZTAP_TEST_READY_DIR"); dir != "" {
		file, _, err := openZTAPLock(dir, readyLockName, "test")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = file.Close() }()
		if err := markBootstrapReady(file); err != nil {
			t.Fatal(err)
		}
		fmt.Println("published")
		_, _ = io.Copy(io.Discard, os.Stdin)
		return
	}

	dir := t.TempDir()
	if _, err := BootstrapLastSuccess(dir); err == nil {
		t.Fatal("accepted unpublished state")
	}
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestBootstrapReadinessRequiresLivePublisher$")
	cmd.Env = append(os.Environ(), "ZTAP_TEST_READY_DIR="+dir)
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = in.Close() }()
	if line, err := bufio.NewReader(out).ReadString('\n'); err != nil || line != "published\n" {
		t.Fatalf("publisher not ready: %q %v", line, err)
	}
	if _, err := BootstrapLastSuccess(dir); err == nil {
		t.Fatal("accepted a different publisher")
	}
	if last, err := bootstrapLastSuccess(dir, cmd.Process.Pid); err != nil || last.IsZero() {
		t.Fatalf("live publisher: %v, %v", last, err)
	}
	_ = in.Close()
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	if _, err := bootstrapLastSuccess(dir, cmd.Process.Pid); err == nil {
		t.Fatal("accepted stale readiness file")
	}
}
