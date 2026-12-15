//go:build linux && integration && phase6

package enforcer

import (
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"golang.org/x/sys/unix"

	"github.com/saadshabir/ZTAP/internal/flow"
	"github.com/saadshabir/ZTAP/internal/policy"
	"github.com/saadshabir/ZTAP/internal/restartproof"
)

func trialCheck(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("%+v", err)
	}
}

func TestPhase6Inherited(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Fatal("phase6 requires a disposable privileged Linux environment")
	}
	for _, layout := range []string{"kubepods.slice", "kubelet.slice/kubelet-kubepods.slice"} {
		for _, mode := range []string{"control", "inherited"} {
			t.Run(layout+"/"+mode, func(t *testing.T) { compareInherited(t, layout, mode == "inherited") })
		}
	}
}

func compareInherited(t *testing.T, layout string, trial bool) {
	parent := createTestCgroup(t)
	for _, part := range strings.Split(layout, "/") {
		parent = createSubCgroup(t, parent, part)
	}
	selected := createSubCgroup(t, parent, "existing.scope")
	id := mustCgroupID(t, selected)
	traffic := restartproof.Start(t, selected, "TestRestartTrafficHelper")

	collection, store, paths := loadTrial(t, parent, selected, trial)
	maps := collection.Maps
	// All original link handles are closed. Both collections get identical
	// encoded fixtures. Only this test's temporary descendants can be targeted.
	unknown := createSubCgroup(t, selected, "new")
	unselected := createSubCgroup(t, parent, "late.scope")
	listener := listenEngineTestUDP(t)
	udp := func(path string, want bool) {
		t.Helper()
		runUDPSendHelperInCgroup(t, path, listener.LocalAddr().String())
		assertEngineUDPDelivery(t, listener, want)
		if got := runUDPReceiveHelperInCgroup(t, path, reserveUDPPort(t)); got != want {
			t.Fatalf("ingress %s delivered=%t want=%t", path, got, want)
		}
	}
	udp(unselected, false)
	checkTrialExceptions(t, maps, parent, unselected, udp)

	tcp := listenEngineTestTCP(t)
	echo := listenEngineTestUDP(t)
	set := restartProofPolicy(id, traffic.Ports.AllowedPort, traffic.EgressPort())
	set.NodeIPs = append(set.NodeIPs, netip.MustParseAddr("127.0.0.2"))
	acceptPort, checkAccept := trialTCPServer(t, selected)
	incoming := set.Rules[0]
	incoming.Protocol = policy.ProtocolTCP
	incoming.Port = acceptPort
	set.Rules = append(set.Rules, incoming)
	set.ClassifiedCgroups = []uint64{id, mustCgroupID(t, unselected)}
	for _, rule := range []policy.Rule{
		{Protocol: policy.ProtocolTCP, Port: uint16(tcp.Addr().(*net.TCPAddr).Port)},
		{Protocol: policy.ProtocolUDP, Port: uint16(echo.LocalAddr().(*net.UDPAddr).Port)},
	} {
		rule.CgroupID = id
		rule.Direction = policy.DirectionEgress
		rule.Peer = set.Rules[0].Peer
		set.Rules = append(set.Rules, rule)
	}

	// Only even epochs allow the canary. Keep all four continuity streams
	// unchanged so a prohibited delivery at any point is a failure.
	canary := listenEngineTestUDP(t)
	for slot := range uint32(2) {
		snapshot := set
		if slot == 0 {
			extra := set.Rules[1]
			extra.Port = uint16(canary.LocalAddr().(*net.UDPAddr).Port)
			snapshot.Rules = append(snapshot.Rules, extra)
		}
		encoded, err := encodePolicySet(slot, snapshot)
		trialCheck(t, err)
		for _, key := range encoded.Classified {
			trialCheck(t, maps["workload_class"].Put(key, uint8(1)))
		}
		for _, entry := range encoded.Subjects {
			trialCheck(t, maps["subject_state"].Put(entry.Key, entry.Value))
		}
		for _, key := range encoded.Nodes {
			trialCheck(t, maps["node_bypass"].Put(key, uint8(1)))
		}
		trialCheck(t, populateRuleMap(t.Context(), maps["policy_rules"], slot, encoded.Rules))
	}

	flip := func(epoch uint64) {
		slot := uint32(epoch % 2)
		trialCheck(t, store.WaitQuiescent(t.Context(), slot))
		trialCheck(t, store.Flip(activeConfiguration{Slot: slot, PolicyEpoch: epoch}))
	}

	flip(1)
	udp(unselected, true)
	checkTrialAccounting(t, maps, unknown, listener, id, trial, udp)
	udp(selected, false)

	checkAccept()
	node, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2)})
	trialCheck(t, err)
	t.Cleanup(func() { _ = node.Close() })
	runUDPSendHelperInCgroup(t, selected, node.LocalAddr().String())
	assertEngineUDPDelivery(t, node, true)
	assertEngineDecisionCountAtLeast(t, maps["decision_counts"], flow.ReasonNodeBypass, flow.DirectionEgress, flow.ActionAllowed, 1)
	assertEngineDecisionCountAtLeast(t, maps["decision_counts"], flow.ReasonDefaultDeny, flow.DirectionIngress, flow.ActionBlocked, 1)

	probe := func(want bool) {
		runUDPSendHelperInCgroup(t, selected, canary.LocalAddr().String())
		assertEngineUDPDelivery(t, canary, want)
	}
	probe(false)
	flip(2)
	probe(true)
	flip(3)
	probe(false)

	p99 := runPhase5UDPLatency(t, selected, echo, phase5PacketRoundTrips)
	const size = 32 << 20
	elapsed := runPhase5TCPTransfer(t, selected, tcp, size)

	traffic.Begin()
	time.Sleep(250 * time.Millisecond)
	before := traffic.Snapshot()
	traffic.RequireProtected(before, restartproof.Report{}, 0)
	egress := traffic.Egress[0].Load()
	for pin, target := range paths {
		recovered, err := link.LoadPinnedLink(pin, nil)
		trialCheck(t, err)
		info, err := recovered.Info()
		trialCheck(t, recovered.Close())
		trialCheck(t, err)
		if info.Cgroup() == nil || info.Cgroup().CgroupId != target {
			t.Fatalf("unexpected link at %s", pin)
		}
	}

	var duration time.Duration
	for epoch := uint64(4); epoch <= 103; epoch++ {
		started := time.Now()
		flip(epoch)
		duration += time.Since(started)
		time.Sleep(time.Millisecond)
	}

	after := traffic.Snapshot()
	traffic.RequireProtected(after, before, egress)
	t.Logf("programs=%d maps=%d udp_p99=%s tcp_mbps=%.0f wait_and_flip_100=%s ingress=%d egress=%d replies=%d", len(collection.Programs), trialMapCount(t, store), p99, phase5TCPMbps(size, elapsed), duration, after.IngressAllowed-before.IngressAllowed, traffic.Egress[0].Load()-egress, after.Replies-before.Replies)
}

func trialMapCount(t *testing.T, store *linuxEngineStore) int {
	t.Helper()
	// The fixture creates the active inner map separately from the collection.
	// Count each kernel object once even if two handles refer to it.
	ids := make(map[ebpf.MapID]struct{})
	record := func(m *ebpf.Map) {
		info, err := m.Info()
		trialCheck(t, err)
		id, ok := info.ID()
		if !ok {
			t.Fatal("kernel did not report a map ID")
		}
		ids[id] = struct{}{}
	}
	for _, m := range store.maps {
		record(m)
	}
	record(store.activeConfigMap)
	return len(ids)
}

func loadTrial(t *testing.T, parent, selected string, trial bool) (*ebpf.Collection, *linuxEngineStore, map[string]uint64) {
	t.Helper()
	id := mustCgroupID(t, selected)
	var spec *ebpf.CollectionSpec
	var err error
	names := guardProgramNames
	if trial {
		spec, err = ebpf.LoadCollectionSpec(os.Getenv("ZTAP_PHASE6_OBJECT"))
		trialCheck(t, err)
		names[0], names[1] = "trial_egress", "trial_ingress"
		for _, name := range []string{"ztap_guard_egress", "ztap_guard_ingress", "ztap_egress", "ztap_ingress"} {
			delete(spec.Programs, name)
		}
		delete(spec.Maps, "attached_cgroup")
		if len(spec.Programs) != 3 {
			t.Fatal("unexpected experimental program set")
		}
	} else {
		spec, err = loadEngine()
		trialCheck(t, err)
	}

	collection, err := ebpf.NewCollection(spec)
	trialCheck(t, err)
	t.Cleanup(collection.Close)
	maps := collection.Maps
	store := linuxEngineStore{maps: maps, activeConfigSpec: spec.Maps["active_config"].InnerMap}
	trialCheck(t, store.initializeActiveConfig())
	t.Cleanup(func() { trialCheck(t, store.activeConfigMap.Close()) })

	// Use a private bpffs directory, never the engine installation namespace.
	pins, err := os.MkdirTemp("/sys/fs/bpf", "ztap-phase6-")
	trialCheck(t, err)
	t.Cleanup(func() { trialCheck(t, os.Remove(pins)) })
	paths := make(map[string]uint64)
	attach := func(path, name string, kind ebpf.AttachType) {
		f, err := os.Open(path)
		trialCheck(t, err)
		defer func() { _ = f.Close() }()
		handle, err := link.AttachRawLink(link.RawLinkOptions{Target: int(f.Fd()), Program: collection.Programs[name], Attach: kind})
		trialCheck(t, err)
		defer func() { _ = handle.Close() }()
		pin := filepath.Join(pins, name)
		trialCheck(t, handle.Pin(pin))
		paths[pin] = mustCgroupID(t, path)
		t.Cleanup(func() { trialCheck(t, os.Remove(pin)) })
	}
	for i, name := range names {
		attach(parent, name, guardAttachTypes[i])
	}
	if !trial {
		for i, name := range []string{"ztap_egress", "ztap_ingress"} {
			attach(selected, name, guardAttachTypes[i])
			key := cgroupStorageKey{CgroupID: id, AttachType: uint32(guardAttachTypes[i])}
			trialCheck(t, maps["attached_cgroup"].Put(&key, &id))
		}
	}

	return collection, &store, paths
}

func checkTrialExceptions(t *testing.T, maps map[string]*ebpf.Map, parent, unselected string, udp func(string, bool)) {
	t.Helper()
	bootstrap := createSubCgroup(t, parent, "bootstrap.scope")
	config := bpfGuardConfig{HostNetnsCookie: ^uint64(0), BootstrapCgroup: mustCgroupID(t, bootstrap)}
	trialCheck(t, maps["guard_config"].Put(uint32(0), &config))
	owner := testCgroupOwner(t, unselected)
	disk, err := ownerToDisk(owner)
	trialCheck(t, err)
	trialCheck(t, maps["host_owners"].Put(owner.CgroupID, disk))
	udp(unselected, true)
	trialCheck(t, maps["host_owners"].Delete(owner.CgroupID))
	api := listenEngineTestTCP(t)
	for d := range uint8(2) {
		key := bootstrapPeerKey{Address: [4]byte{127, 0, 0, 1}, Port: uint16(api.Addr().(*net.TCPAddr).Port), Direction: d}
		trialCheck(t, maps["bootstrap_peers"].Put(&key, uint8(1)))
	}
	runPhase5TCPTransfer(t, bootstrap, api, 4096)
	udp(bootstrap, false)

	// Model host sockets with the fixture namespace's actual cookie.
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	trialCheck(t, err)
	cookie, err := unix.GetsockoptUint64(fd, unix.SOL_SOCKET, unix.SO_NETNS_COOKIE)
	trialCheck(t, unix.Close(fd))
	trialCheck(t, err)
	config.HostNetnsCookie = cookie
	trialCheck(t, maps["guard_config"].Put(uint32(0), &config))
	udp(unselected, true)
	config.HostNetnsCookie = ^uint64(0)
	trialCheck(t, maps["guard_config"].Put(uint32(0), &config))
}

func checkTrialAccounting(t *testing.T, maps map[string]*ebpf.Map, unknown string, listener *net.UDPConn, id uint64, trial bool, udp func(string, bool)) {
	t.Helper()
	reader, err := ringbuf.NewReader(maps["flow_events"])
	trialCheck(t, err)
	t.Cleanup(func() { trialCheck(t, reader.Close()) })
	udp(unknown, false)

	// Characterize the observed split. A passing test reproduces the
	// mismatch; it cannot be used as an equivalence or release gate.
	for d := range uint32(2) {
		key := uint32(flow.ReasonDefaultDeny)*4 + d*2
		n, err := lookupPerCPUCounter(maps["decision_counts"], key)
		trialCheck(t, err)
		guardKey := engineGuardBlockKey{CgroupId: mustCgroupID(t, unknown), PolicyEpoch: 1, Direction: d}
		var counts []uint64
		trialCheck(t, maps["guard_blocks"].Lookup(&guardKey, &counts))
		var blocks uint64
		for _, count := range counts {
			blocks += count
		}
		t.Logf("unknown descendant direction=%d guard_blocks=%d subject_denies=%d", d, blocks, n)
		if blocks != 1 || (trial && n != 0) || (!trial && n != 1) {
			t.Fatal("descendant accounting changed, reassess the Phase 6 finding")
		}
	}
	if !trial {
		event := readFlowEvent(t, reader, uint16(listener.LocalAddr().(*net.UDPAddr).Port), flow.ProtocolUDP, flow.DirectionEgress, time.Second)
		assertEngineDecision(t, event, flow.ActionBlocked, flow.ReasonDefaultDeny, 1, id)
	} else if reader.AvailableBytes() != 0 {
		t.Fatal("unexpected subject event for unknown descendant")
	}
}

// Create the listener inside the selected cgroup before publishing its rule.
// The accepted socket must be able to reply without a reverse TCP rule.
func trialTCPServer(t *testing.T, path string) (uint16, func()) {
	t.Helper()
	dir, err := os.Open(path)
	trialCheck(t, err)
	defer func() { _ = dir.Close() }()
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestPhase6AcceptHelper$")
	cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(dir.Fd())}
	cmd.Env = append(os.Environ(), "ZTAP_PHASE6_ACCEPT=1")
	stdout, err := cmd.StdoutPipe()
	trialCheck(t, err)
	trialCheck(t, cmd.Start())
	t.Cleanup(func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	})
	var port uint16
	trialCheck(t, binary.Read(stdout, binary.BigEndian, &port))
	return port, func() {
		addr := net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)}
		peer, err := net.DialTimeout("tcp4", addr.String(), 2*time.Second)
		trialCheck(t, err)
		defer func() { _ = peer.Close() }()
		trialCheck(t, peer.SetReadDeadline(time.Now().Add(2*time.Second)))
		var reply [1]byte
		_, err = io.ReadFull(peer, reply[:])
		trialCheck(t, err)
		if reply[0] != 1 {
			t.Fatal("bad TCP reply")
		}
		trialCheck(t, cmd.Wait())
	}
}

func TestPhase6AcceptHelper(t *testing.T) {
	if os.Getenv("ZTAP_PHASE6_ACCEPT") != "1" {
		t.Skip("helper")
	}
	listener := listenEngineTestTCP(t)
	trialCheck(t, binary.Write(os.Stdout, binary.BigEndian, uint16(listener.Addr().(*net.TCPAddr).Port)))
	trialCheck(t, listener.SetDeadline(time.Now().Add(15*time.Second)))
	peer, err := listener.AcceptTCP()
	trialCheck(t, err)
	defer func() { _ = peer.Close() }()
	_, err = peer.Write([]byte{1})
	trialCheck(t, err)
}
