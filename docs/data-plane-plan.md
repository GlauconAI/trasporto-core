# Data-plane and consumer implementation plan

> For agentic workers: use subagent-driven-development and test-driven-development. Review specification first, then quality/security, and do not publish or execute services.

**Goal:** Provide a reproducible isolated official-backup and age round-trip, then consume the exact built public package from the private deployment instead of cloning the kernel.

**Architecture:** transport.py owns bounded native-age file encryption, trusted receipts and atomic publication. lab.py owns only generated test state and explicit official archive commands; openclaw.py remains argv-plan-only. Private deployment adapters and dependency locks live outside this repository.

**Stack:** Python 3.11+ standard library, unittest, external operator-pinned age 1.3.2 and OpenClaw 2026.10.5.

## Task 1 — age adapter (producer)

- [x] Create tests/test_transport.py with failing seal/unseal round-trip using a fake executable; assert exclusive output, restrictive permissions, receipt digest/binding checks, wrong-key/nonzero/timeout refusal, truncated/tampered input refusal, file bounds, path aliases and no published partial plaintext. Before implementation run `PYTHONPATH=src python3 -m unittest discover -s tests -p test_transport.py -v` and preserve RED log privately.
- [x] Implement src/trasporto/transport.py, minimal stdlib process helper if needed. Central path guards and existing atomic no-replace publication must be reused rather than copied. SafeError contains no input values/raw stderr. Run focused and full suite GREEN, commit generic author metadata.
- [x] Add an opt-in real age integration suite using explicit `TRASPORTO_TEST_AGE` / `TRASPORTO_TEST_AGE_KEYGEN` absolute paths, generated one-time keys and temporary private roots. Exercise actual tamper/truncation/wrong identity and non-publication; do not store any generated key in tracked fixtures.

## Task 2 — official generated-state lab (producer)

- [x] Add tests/test_lab.py using fake OpenClaw backend responses and fake age; require explicit binaries and assert every command environment uses generated state/config/HOME, unknown versions refuse, service/remote commands cannot occur, old targets remain intact, failures do not claim acceptance. Observe focused RED before implementing.
- [x] Implement src/trasporto/lab.py and opt-in real integration coverage. Generate config, workspace and a simple closed SQLite fixture; no real sessions/credentials. Run official create/verify, encryption/decryption, official verify/restore and fixture byte/logical checks. Child output is private and bounded; returned report clearly labels fixture-only scope.
- [ ] Parent runs exact installed CLI help and real isolated lab with pinned test binaries, independently reads restored fixture and verifies controls remain untouched.

## Task 3 — CLI and packaging (producer)

- [x] Add explicit `lab` CLI flags, safe error output and help boundaries; existing `commands` never executes. Add subprocess CLI tests. Bump distribution/import/test expectations to 0.1.0a2.
- [x] Update README/SECURITY and release allowlist for these two reviewed docs and new .py files only. Exclude all generated state, keys, archives and private logs. Default tests remain runnable without external binaries; integration tests skip with an explicit dependency reason.
- [x] Run full suite and check-release, self-review, lock exact clean commit and pause writes. Preserve TDD logs privately. No remote/push.


## Task 4 — local consumer and acceptance (parent)

- [ ] Create a private thin consumer outside the public repository with exact wheel/version/hash lock and imports only from the installed package. No vendored public src, default live writes or lifecycle execution. Point Project navigation to this consumer for future development verification.
- [ ] Map current private contracts to public primitives and list every unresolved behavioral gap; use generated fixtures for data-plane acceptance and read-only live control-plane reconciliation only. Keep historical tools immutable as evidence, not an alternative maintained core. Do not falsely declare all production mechanisms replaced.
- [ ] Separate spec then quality review, fresh wheel/sdist install, source/package/history privacy scans, real lab and pinned-consumer checks. Update the existing private Project with candidate identity, adoption level, remaining integration gates and next action before any real migration is considered.
