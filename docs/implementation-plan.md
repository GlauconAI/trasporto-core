# Trasporto standalone alpha implementation plan

> For agentic workers: use subagent-driven-development or executing-plans task by task, with test-driven-development and separate spec/compliance then quality/security review.

**Goal:** Build and freeze an independently runnable offline candidate without private data or production side effects.

**Architecture:** One importable Python package and CLI; strict profiles and content-bound plans; metadata inventory, bounded synthetic offline archive, pure lifecycle, official OpenClaw command plans, synthetic demo and allowlist release export. Production service execution and real provider credentials are outside this iteration's execution authority and remain visible acceptance gaps.

**Tech stack:** Python standard library runtime; setuptools build backend; unittest; generic JSON schemas/documents. No daemon, cloud service or LLM runtime.

## Task 1 — contract and clean baseline

- [x] Create independent empty-history repository and ignored feature worktree.
- [x] Write `docs/specification.md` and this implementation plan from the approved architecture.
- [x] Record module boundaries and candidate limits in README/SECURITY before release checking.

## Task 2 — strict profiles, metadata inventory and immutable plans

Files: `src/trasporto/{profiles,inventory,plans,integrity}.py`, `tests/test_profiles.py`, `tests/test_inventory.py`, `tests/test_plans.py`.

- [x] Write tests for wrong schema/unknown fields, versions unequal, generic agent discovery, external required resource blockers and changed trusted plan digest.
- [x] Run `PYTHONPATH=src python3 -m unittest discover -s tests -v`; record expected missing-behavior failures outside public export.
- [x] Implement only the tested contracts. Use `ValueError`-derived safe errors without input dumps. Deterministic manifests use `json.dumps(sort_keys=True, separators=(',', ':'))` and SHA-256.
- [x] Re-run focused tests; preserve full coverage of classified resources; commit only this repository's files using generic author metadata.

## Task 3 — bounded offline archive and pure lifecycle

Files: `src/trasporto/{archive,lifecycle}.py`, `tests/test_archive.py`, `tests/test_lifecycle.py`.

- [x] Write real filesystem tests using `tempfile.TemporaryDirectory` for byte-equivalent fixture round trip, Unicode/space paths, member/size bounds, traversal/duplicate/link rejection, pre-existing target rejection and clean failure.
- [x] Write pure state tests for expected transitions, wrong epoch/host/operation/plan, unknown source writers, missing verification evidence and no automatic restart on failure.
- [x] Observe failures before adding code; implement the smallest safe behavior; run both modules and prior tests to green.
- [x] Verify synthetic format is clearly distinct from official archives; official recovery is never performed by the synthetic extractor.

## Task 4 — official command plans and CLI demonstration

Files: `src/trasporto/{openclaw,cli,__main__}.py`, `tests/test_openclaw.py`, `tests/test_cli.py`.

- [x] Write subprocess CLI tests with synthetic inputs and explicit temp outputs; use fake backend for any upstream command.
- [x] Assert `commands` emits argv without executing it, does not guess unsupported releases, describes install's start side effect and never inherits an unbound live profile.
- [x] Implement `python3 -m trasporto demo --output <fresh-temp-child>` and output explicit offline-only acceptance; test varying agent count and failure exits.
- [x] Run full suite and CLI help/demo; verify no real Gateway or network operation occurred.

## Task 5 — packaging and public-tree safety

Files: `pyproject.toml`, `LICENSE`, `SECURITY.md`, `CONTRIBUTING.md`, `README.md`, `src/trasporto/release.py`, `tests/test_release.py`, `examples/`, `.github/workflows/ci.yml`.

- [x] Write release scanner/export tests that reject private file classes, known credentials, personal absolute paths, symlinks and untracked artifacts; never copy `.git` or private operation outputs.
- [x] Add generic machine/profile examples and documentation explaining public core versus private instance, version support and pending real acceptance.
- [ ] Build using isolated `python -m build`, inspect wheel/sdist, install the wheel in a fresh venv and run its demo outside checkout.
- [x] Run `check-release` against the exact public candidate; inspect history author metadata and release manifest. No remote or publishing step.

## Task 6 — review, freeze and owner checkpoint

- [x] Producer self-check against every specification requirement and all deliberate gaps.
- [ ] Commit exact candidate; separate read-only spec review, fix and re-review until no open scope findings.
- [ ] Separate read-only quality/security review of locked candidate, fix and re-review as needed.
- [ ] Record exact commit/hash, commands/test counts, built-artifact checks, safety findings, production/runtime hashes and unverified two-host gates in the existing private Project.
- [ ] Deliver candidate and a precise next acceptance action, not a claim of public beta release or production migration completion.
