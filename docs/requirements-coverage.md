# Offline requirement coverage map

This is a navigation map, not an acceptance receipt. All changes after the pinned
baseline require fresh applicable evidence. No item is marked passed by this file.

| Requirement | Implementation surface | Evidence required before acceptance |
| --- | --- | --- |
| R01 single public kernel | package, private consumer boundary | Installed origin and module byte identity; no source fallback |
| R02 exact versions/capabilities | environment, openclaw, capture | Exact selected environment and unsupported-version refusal |
| R03 public/private isolation | release | Tree/history/distribution privacy review |
| R04 profiles and physical paths | profiles, integrity, capture | Aliases, unsafe paths, replacement and overlap refusal |
| R05 native database authority | capture | Packet-bound per-database generation and verification |
| R06 full resource coverage | coverage, inventory | Complete required union with no duplicate authority |
| R07 Git and worktree state | git_restore, layers | Local refs, dirty/index/deletion/link restoration |
| R08 encrypted layers | crypto, layers | Authenticated byte identity and refusal cases |
| R09 authenticated ingress/set binding | layers | Independent selected anchors, full layer set and authenticated ingress |
| R10 fresh layered restore/publication | restore, materialize | Full generated chain, new-root readback, multi-root journal and uncertain publication |
| R11 field-level relocation | relocation | Closed pointer CAS and new physical-root proof |
| R12 environment/rebuild/reauth | environment | Exact tool/platform selection and finding closure |
| R13 evidence/time/required set | evidence | Authentic observation sources, bounded freshness and complete required checks |
| R14 read-only authority | authority | Raw full-chain binding, epoch and single-active-host invariants |
| R15 durable local commit | authority_store | CAS, marker, crash boundaries and idempotent replay |
| R16 current independent checkpoint | operator, private control context | Fresh challenge, peer, host and operation binding |
| R17 permit TTL/renew/revoke | authority_events | Finite expiry, fresh renewal and no implied process stop |
| R18 physical identity/exact argv | operator | Package/tool/wrapper/service byte and argv agreement |
| R19 inert manual lifecycle | operator | Bound manual steps; no execution path |
| R20 metadata-only freeze tail | operator | Exact bounded exceptions; recapture on unexplained drift |
| R21 acceptance windows | acceptance | Dynamic required set; continuous 900-second common hard window and independent 24-hour soft window |
| R22 failure and new-generation return | operator, authority | No auto-start; higher epoch and new operation/permit/capture |
| R23 terminal ownership and resources | operator | Every outcome, unknown/residual resources and unique next action |
| R24 installed integration | package, private consumer | Fresh wheel identity and full generated content readback |
| R27 packaging/provenance | release, build metadata | Exact artifacts, history, privacy, licenses and upload separation |
| R28 bounded resource failure | layers, restore, materialize | Actual peak space, finite deadlines, owned cleanup and retained failures |

R25 (active production adoption) and R26 (real two-host migration) are not part of
the 26 offline requirements. They remain unaccepted until separately authorized
field work supplies current evidence. Synthetic provider or channel observations
never prove a real account, service or host is healthy.
