// Command bpfgen builds the engine bindings and their compressed text assets.
package main

import (
	"bytes"
	"encoding/base64"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"github.com/klauspost/compress/gzip"
)

func main() {
	check := flag.Bool("check", false, "compare generated files with the checkout")
	flag.Parse()
	if err := run(*check); err != nil {
		fmt.Fprintln(os.Stderr, "bpfgen:", err)
		os.Exit(1)
	}
}

func run(check bool) error {
	repoRoot, err := findRepoRoot()
	if err != nil {
		return err
	}
	pkgDir := filepath.Join(repoRoot, "internal", "enforcer")
	tmp, err := os.MkdirTemp(pkgDir, ".bpfgen-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tmp) }()

	cmd := exec.Command("go", "run", "github.com/cilium/ebpf/cmd/bpf2go",
		"-no-strip", "-target", "bpfel,bpfeb", "-output-dir", tmp,
		"engine", "../../bpf/engine.c", "--", "-I../../bpf")
	cmd.Dir = pkgDir
	cmd.Env = append(hostEnv(), "GOPACKAGE=enforcer")
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("bpf2go: %w", err)
	}

	var outputs []string
	for _, stem := range []string{"engine_bpfel", "engine_bpfeb"} {
		if err := packEngine(tmp, stem); err != nil {
			return err
		}
		outputs = append(outputs, stem+".elf.gz.b64", stem+".go")
	}
	for _, name := range outputs {
		src, dst := filepath.Join(tmp, name), filepath.Join(pkgDir, name)
		if check {
			generated, err := os.ReadFile(src)
			if err != nil {
				return err
			}
			current, err := os.ReadFile(dst)
			if err != nil {
				return err
			}
			if !bytes.Equal(current, generated) {
				return fmt.Errorf("%s is stale; run make generate", name)
			}
		} else if err := os.Rename(src, dst); err != nil {
			return err
		}
	}
	return nil
}

func packEngine(dir, stem string) error {
	object, err := os.ReadFile(filepath.Join(dir, stem+".o"))
	if err != nil {
		return err
	}
	var compressed bytes.Buffer
	// Pin the encoder so supported Go toolchains produce identical assets.
	w := gzip.NewWriter(&compressed)
	if _, err := w.Write(object); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}

	// 57 input bytes produce one 76-column base64 line.
	var encoded strings.Builder
	for chunk := range slices.Chunk(compressed.Bytes(), 57) {
		encoded.WriteString(base64.StdEncoding.EncodeToString(chunk))
		encoded.WriteByte('\n')
	}
	asset := stem + ".elf.gz.b64"
	if err := os.WriteFile(filepath.Join(dir, asset), []byte(encoded.String()), 0o644); err != nil {
		return err
	}

	goFile := filepath.Join(dir, stem+".go")
	content, err := os.ReadFile(goFile)
	if err != nil {
		return err
	}
	embed := "//go:embed " + stem + ".o\nvar _EngineBytes []byte"
	const reader = "reader := bytes.NewReader(_EngineBytes)"
	const decodedReader = `object, err := engineObjectBytes()
	if err != nil {
		return nil, fmt.Errorf("decode embedded engine: %w", err)
	}
	reader := bytes.NewReader(object)`
	binding := string(content)
	if !strings.Contains(binding, embed) || !strings.Contains(binding, reader) {
		return fmt.Errorf("unexpected bpf2go layout in %s", goFile)
	}
	binding = strings.Replace(binding, embed, "//go:embed "+asset+"\nvar encodedEngine string", 1)
	binding = strings.Replace(binding, reader, decodedReader, 1)
	return os.WriteFile(goFile, []byte(binding), 0o644)
}

// hostEnv returns the current environment with GOOS/GOARCH/CGO_ENABLED
// stripped so the spawned bpf2go always builds natively (go generate may be
// invoked with GOOS=linux from another development host).
func hostEnv() []string {
	var env []string
	for _, kv := range os.Environ() {
		key := kv
		if i := strings.IndexByte(kv, '='); i >= 0 {
			key = kv[:i]
		}
		if key == "GOOS" || key == "GOARCH" || key == "CGO_ENABLED" {
			continue
		}
		env = append(env, kv)
	}
	return env
}

func findRepoRoot() (string, error) {
	cwd, err := os.Getwd()
	if err != nil {
		return "", err
	}
	dir, err := filepath.Abs(cwd)
	if err != nil {
		return "", err
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", fmt.Errorf("go.mod not found above %s", cwd)
		}
		dir = parent
	}
}
