# Compatibility and candidate status

This checkout contains development changes, not an accepted or published release.
New candidates use a distinct distribution version and artifact digest; the current
candidate is 0.1.0a10. Do not identify changed source with the digest of a previously
built wheel. Version numbering does not imply acceptance or publication.

## Separate compatibility surfaces

| Surface | Scope | Qualification |
| --- | --- | --- |
| Python runtime | Python 3.11 or newer; standard library | Source support declaration, not a new test result |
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
