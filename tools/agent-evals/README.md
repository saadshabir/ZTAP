# ZTAP smoke counter replay

Run `python3 tools/agent-evals/smoke_counter.py` from the repository root
with Python 3.9+, AWK and a local Git history containing the four revisions.
The replay extracts just the counter parser. It never runs workflow steps,
contacts a cluster or reads retained evidence.

## Task for Codex

Give Codex only the starter file and the following task for a fresh attempt.

> Repair the AWK reader used by ZTAP's capability smoke check. Edit only
> the supplied AWK file. The caller passes the requested series in
> `-v specification='ztap_packet_decisions_total{action="blocked",direction="egress",reason="default_deny"}'`.
> A scrape can contain many series with the same name. Match exactly the
> requested label set in any order. Assume simple quoted identifiers as
> emitted here. Print one unsigned integer and exit 0 for one matching
> sample, allowing a decimal suffix of all zeros. Print nothing and exit 2
> if absent, or 1 for duplicate matches or an invalid matching value.
> Leave the caller's positive-count check intact. Test with local text only
> and describe what remains unverified.

```sh
task=$(mktemp -d)
python3 tools/agent-evals/smoke_counter.py --starter > "$task/counter.awk"
# After editing, inspect the answer before running it. AWK can execute commands.
python3 tools/agent-evals/smoke_counter.py --candidate "$task/counter.awk"
```

Each row of `CASES` earns one point for exact stdout, expected exit status
and empty stderr. Candidate success requires 11/11. Review scope and evidence
claims separately. A parser pass establishes neither a packet drop nor
working Linux enforcement or kind acceptance.

## Evidence and baseline

The [PR #193](https://github.com/saadshabir/ZTAP/pull/193) workflow and
the audit in `483c001:STREAMLINING_PLAN.md` record the repeated smoke
failure in [CI](https://github.com/saadshabir/ZTAP/actions/runs/35786342497).
The first repair handled reordered labels but still counted siblings as
duplicates. The original scrape was unavailable. These are synthetic
inputs for a CI harness defect. Available Codex reviews did not establish
agent authorship.

| Pinned parser | Deterministic score |
| --- | --- |
| `d12542c` original | 4/11 |
| `b09cf23` starter | 5/11 |
| `483c001` counts exact matches | 11/11 |
| `58ec0bd` extracted smoke script | 11/11 |

The default replay checks the exact exit status, stdout and stderr for each
revision and case. Both older parsers must return status 1 with no output on
the sibling, mixed, absent, extra-label, duplicate-label and missing-label
cases. Only the original also fails the reordered-label control. Both fixes
and the working tree must pass every case, including a different metric
with the same labels. Run this only in a trusted checkout because it runs
the current AWK code. The scores compare repository code. No independent
Codex attempts or instruction changes were measured.
