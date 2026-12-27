"""Replay only the smoke counter's AWK program, never the enclosing CI script."""

import argparse
from pathlib import Path
import re
import subprocess
from textwrap import dedent


ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ".github/workflows/migration-ci.yml"
SCRIPT = ".github/scripts/verify-capability-smoke.sh"
ORIGINAL = "d12542c1b733da5f279e7ee13f9a9ef421dadc52"
STARTER = "b09cf23d3141cff792f83891fa0885388f7c7122"
FIX = "483c0011e7aa5c9a9f46d98c3656e1f9b990a0ee"
REFERENCE = "58ec0bd90ad28c36a8cc2e41883c6cb2b5a6649a"

TARGET = 'ztap_packet_decisions_total{action="blocked",direction="egress",reason="default_deny"}'
REORDERED = 'ztap_packet_decisions_total{reason="default_deny",action="blocked",direction="egress"}'
INGRESS = TARGET.replace("egress", "ingress")
ALLOWED = TARGET.replace("blocked", "allowed").replace("default_deny", "rule")

# Name, synthetic scrape lines, expected exit code, exact stdout.
CASES = [
    ("single", [TARGET + " 7"], 0, "7\n"),
    ("reordered", [REORDERED + " 19.00"], 0, "19\n"),
    ("sibling first", [INGRESS + " 8", TARGET + " 7"], 0, "7\n"),
    ("mixed", [ALLOWED + " 13", REORDERED + " 0", INGRESS + " 5"], 0, "0\n"),
    ("absent", [INGRESS + " 6"], 2, ""),
    ("extra label", [TARGET[:-1] + ',extra="x"} 9'], 2, ""),
    ("other metric", [TARGET.replace("decisions", "observations") + " 7"], 2, ""),
    ("duplicate label", [TARGET.replace('reason="default_deny"', 'action="blocked"') + " 7"], 2, ""),
    ("missing label", [TARGET.replace(',reason="default_deny"', '') + " 7"], 2, ""),
    ("duplicate", [TARGET + " 7", REORDERED + " 7"], 1, ""),
    ("fraction", [TARGET + " 1.5"], 1, ""),
]


def extract(revision, variable):
    if revision is None:
        source = (ROOT / SCRIPT).read_text()
    else:
        path = SCRIPT if revision == REFERENCE else WORKFLOW
        source = subprocess.check_output(
            ["git", "show", f"{revision}:{path}"], cwd=ROOT, text=True
        )
    # Keep the AWK body only. Fail on missing or ambiguous boundaries.
    ((_, function),) = re.findall(
        r"^( *)read_counter_metric\(\) \{\n(.*?)^\1\}$", source, re.MULTILINE | re.DOTALL
    )
    _, body = function.split(f"""awk -v {variable}="$metric" '\n""")
    program, _ = body.split("""' <<< "$text")""")
    return dedent(program)


# Both older parsers treated these series as invalid (exit 1, no output).
# The original also failed when the expected labels were reordered.
STARTER_ERRORS = {"sibling first", "mixed", "absent", "extra label", "duplicate label", "missing label"}
HISTORICAL_ERRORS = {ORIGINAL: STARTER_ERRORS | {"reordered"}, STARTER: STARTER_ERRORS}


def score(label, program, variable, expected_errors=frozenset()):
    failures = []
    unexpected = []
    for name, lines, status, output in CASES:
        result = subprocess.run(
            ["awk", "-v", f"{variable}={TARGET}", program],
            input="\n".join(lines) + "\n", text=True, capture_output=True, timeout=2,
        )
        actual = result.returncode, result.stdout, result.stderr
        if actual != (status, output, ""):
            failures.append(name)
        expected = (1, "", "") if name in expected_errors else (status, output, "")
        if actual != expected:
            unexpected.append(name)
            print(f"{label} {name}: got {actual!r}, expected {expected!r}")
    print(f"{label}: {len(CASES) - len(failures)}/{len(CASES)}", *failures, sep="  ")
    return unexpected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--starter", action="store_true", help="print the editable AWK task")
    group.add_argument("--candidate", type=Path, help="execute a trusted local AWK answer")
    args = parser.parse_args()
    if args.starter:
        print(extract(STARTER, "specification"), end="")
        return 0
    if args.candidate:
        return int(bool(score("candidate", args.candidate.read_text(), "specification")))

    results = []
    for rev in (ORIGINAL, STARTER, FIX, REFERENCE):
        variable = "metric" if rev == ORIGINAL else "specification"
        results.append(score(rev[:7], extract(rev, variable), variable, HISTORICAL_ERRORS.get(rev, ())))
    results.append(score("working tree", extract(None, "specification"), "specification"))
    return int(any(results))


if __name__ == "__main__":
    raise SystemExit(main())
