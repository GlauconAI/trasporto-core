# Compatibility and candidate status

This checkout contains development changes, not an accepted or published release.
New candidates use a distinct distribution version and artifact digest; the current
candidate is 0.1.0a11. Do not identify changed source with the digest of a previously
built wheel. Version numbering does not imply acceptance or publication.

## Separate compatibility surfaces

| Surface | Scope | Qualification |
| --- | --- | --- |
| Python runtime | Python 3.11+ on Linux; Python 3.13+ on macOS for subprocess workflows; standard library | Source support declaration, not a new test result |
| Filesystem core | Local macOS/Linux POSIX namespaces with required atomic operations | Unsupported durability, ownership or namespace guarantees refuse |
| Legacy schema-1 profile and official lab | Exact OpenClaw 2026.10.5 | Do not substitute another release |
| Schema-2 capture/restore fixtures | Exact OpenClaw 2026.10.5 and 2026.10.9, separately selected tools | Historical fixture evidence is not blanket compatibility |
| S06 materialization | Explicit generated fixture roots and selected environment context | No production-root installation or activation |
| S07 manual plans and acceptance | Constructor-selected synthetic observations and raw proof lineage | Development candidate; acceptance and integration pending |
| Real two-host migration | Not qualified | Requires a fresh operation-specific deployment and field acceptance |

An installed OpenClaw version newer than these fixture versions is not silently
accepted. Recheck exact capabilities, executable bytes, schema and native database
behavior before extending a deployment policy. Never downgrade a production host
to satisfy a historical fixture.

## Evidence does not follow changed bytes

Previously passed tests apply only to their recorded source or installed artifact.
They do not certify the S07 changes in this checkout. A historical final-receipt
failure remains unresolved; a subsequent successful diagnostic run does not erase
it. A historical restore fixture was also blocked by capacity; a later run with
sufficient space establishes a separate result, not retrospective success.
Neither is a published compatibility promise.

Space admission compares genuine free capacity with the selected per-filesystem
coexistence budget. A fixture budget is not a measurement of package size. Analyze
fixture estimates separately from production floors; never mock free capacity or
lower a production guard to obtain a passing integration result.

## Upgrade and recovery

Keep the active deployment's exact wheel, hash, dependency lock and environment.
Install a new candidate into a separate environment; never use an editable install
or source-path fallback as installed-package evidence. Replacing a Python package
does not migrate authority state, start services or grant custody. Return to the
previous pinned environment if candidate acceptance fails; retain failed output
and receipts without replaying uncertain publications.

## Offline test environment

Run the source suite with `python tests/run_offline.py`. The runner normalizes
only the test temporary namespace to its physical path before creating fixtures;
production APIs still reject symlink ancestors. A caller-supplied deployment path
is never normalized to bypass namespace admission.

Full subprocess workflows require `os.waitid` and `WNOWAIT` to retain child identity
until cleanup. Python added macOS `os.waitid` in 3.13; macOS 3.11 is not supported
for these workflows. Linux remains supported from 3.11 when the capability exists.
The runner checks this requirement before selecting the full suite, without
silently skipping tests. CI uses Linux 3.11/3.13 and macOS Intel 3.13/3.14, with fail-fast
disabled so each platform reports its own result. This does not change the
immutable a10 artifacts or imply compatibility with untested OpenClaw releases.

## Unreleased CI portability fixes

The development tree is `0.1.0a11`; immutable a10 downloads do not contain
these subsequent changes. Pipe endpoint identity now includes the descriptor's
read/write access mode, because Linux may give both pipe ends identical stat
metadata. The check rejects a same-inode wrong-direction replacement before I/O.

Linux CI installs zsh explicitly for syntax-only wrapper tests. macOS CI pins
`macos-15-intel` rather than the capacity-constrained hosted ARM queue. These
jobs do not certify Apple Silicon deployment or a real two-host migration.

### SQLite extension-control build differences

Hosted macOS Python builds may omit `Connection.enable_load_extension` even on
supported Python releases. Generated probes confirmed this on macOS Python 3.13
and 3.14. When the legacy API is absent, the core disables extension loading via
`SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION` and verifies the resulting setting with
`getconfig`. Missing or unverified control remains a refusal, not a silent bypass.
Linux Python 3.11 retains the legacy API path. Manual CI dispatch runs focused
capability checks; push/pull-request runs retain the full offline suite afterward.

The two positive two-root tests with retained old trees or quarantine proofs use
a finite 180-second fixture budget. A reproduced 60-second budget exhaustion
during final root readback previously surfaced as publication-unknown. This
changes selected generated-test inputs only, not production defaults, deadline
checks, failure semantics, or the separate short-deadline refusal tests.

Focused portability run `46579223376` passed on all four declared CI environments
for source `db155c0716c2b7f3aadde6159d80700ced7c39d0`. It selected 20 tests per
environment (the alternate-API-only test is skipped on Python 3.11). Distribution
and the complete source suite were not selected by that manual diagnostic run;
full-suite acceptance remains separate.
