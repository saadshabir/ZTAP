"""Run package tests only if every named Go file participates in the build."""

import argparse
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dry-run", action="store_true", help="check selection without testing")
    parser.add_argument("files", nargs="+", type=Path)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    packages = set()
    for path in args.files:
        if path.suffix != ".go" or not path.is_file() or path.is_symlink():
            parser.error(f"expected a Go source file: {path}")
        try:
            relative = path.resolve().relative_to(root)
        except ValueError:
            parser.error(f"outside this checkout: {path}")
        if relative.parts[0] not in ("internal", "cmd", "tools", "deployments"):
            parser.error(f"outside ZTAP package trees: {path}")
        packages.add(f"./{relative.parent}")

    # Keep selection and execution identical. Inherited -tags or -run can
    # enable privileged tests or silently select no tests.
    env = dict(os.environ, GOFLAGS="-p=1 -buildvcs=false", GOMAXPROCS="2")
    env.setdefault("GOCACHE", str(root / ".cache/go-build"))
    fields = ("GoFiles", "CgoFiles", "TestGoFiles", "XTestGoFiles")
    listing = ["go", "list", "-find", "-race", "-json=Dir," + ",".join(fields)]
    result = subprocess.run(listing + sorted(packages), cwd=root, env=env, stdout=subprocess.PIPE)
    if result.returncode:
        return result.returncode

    # go list emits one JSON object per package, without an enclosing array.
    remaining = result.stdout.decode().strip()
    selected = set()
    while remaining:
        pkg, end = json.JSONDecoder().raw_decode(remaining)
        remaining = remaining[end:].lstrip()
        if not (pkg.get("TestGoFiles") or pkg.get("XTestGoFiles")):
            parser.error(f"no test files selected in {pkg['Dir']}")
        selected.update(Path(pkg["Dir"]) / name for field in fields for name in pkg.get(field, []))
    for path in args.files:
        if path.resolve() not in selected:
            parser.error(f"{path} excluded from race tests; check platform and build tags")

    command = ["go", "test", "-race", "-count=1", *sorted(packages)]
    settings = [f"{key}={env[key]}" for key in ("GOMAXPROCS", "GOFLAGS", "GOCACHE")]
    print(f"cd {shlex.quote(str(root))} && {shlex.join(['env', *settings, *command])}", flush=True)
    if not args.dry_run:
        return subprocess.run(command, cwd=root, env=env).returncode


if __name__ == "__main__":
    sys.exit(main())
