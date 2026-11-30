# Read-only authority implementation plan

> For agentic workers: use subagent-driven-development, TDD RED/GREEN and exact-candidate spec then quality review. No production or real authority operations.

Goal: add one pure verification kernel that private consumers reuse, without implementing lifecycle execution or a private fork.

1. Add tests/test_authority.py and generic fixture builder within tests (or deterministic cli demo helper shared through public API). Begin with observable failing validation tests; use existing integrity.digest for fixture hashing. Implement src/trasporto/authority.py only after RED. Keep schemas and transition checks from authority-specification.md exact. Return bounded metadata, no caller-forged verified-state trust shortcuts.
2. Independently cover chain/current checkpoint/successor trust distinction, everypermitbinding/time/request/gate refusal, phase transition and no-I/O limits, pathological input bounds. Preserve RED/GREEN evidence outside source. Fix discovered issues in same owner; do not relax schema/tests to getgreen.
3. Add pure cli.authority_demo() and authority-demo command with generic in-memory data; no live inputs, real issuer or writes. Update version0.1.0a3 and exact README/SECURITY/package/release doc allowlist; tests verify safe output/limitations and no auth claims. Keep current commands/lab behavior and prior protections intact.
4. Producer full suite (default has two explicit opt-in external skips) and check-release, generic Git author/committer, clean lock. Parent performs spec then quality review, new builds/privacy/sourceparity, installed consumer update and actual age/OpenClaw regression; consumer still reports full production adoptionfalse. Parent alone owns private Project/evidence updates; no new Project/ThinWork or configuredAgentcommunication.
