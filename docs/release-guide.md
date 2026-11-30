# Local candidate and publication procedure

Implementation, acceptance, local packaging and public upload are separate states.
This checkout is an unverified development candidate. No release asset or remote
repository is claimed to exist. Do not publish private execution receipts.

## Candidate inputs

- A clean, fixed source commit and distribution version.
- Explicit build-tool versions and a new isolated build environment.
- A public file allowlist, third-party provenance and license decisions.
- A requirement-to-evidence matrix with artifact identities and explicit NOT RUN,
  blocked and unresolved entries. Passing counts alone are not acceptance.
- Compatibility and recovery instructions matching the actual implemented APIs.

## Local sequence (not executed by these instructions)

1. Finish source changes before freezing a release identity. Include new intended
   public files in the tracked file set; the existing export command scans tracked
   working-tree bytes, not untracked files or Git history.
2. Run affected behavior tests, the appropriate regression suite and exact native
   fixtures. Preserve each command's terminal status. Reuse only evidence whose
   recorded bytes and conditions still apply.
3. Run the existing `trasporto check-release --repository /srv/example/source`
   allowlist check. Independently inspect all reachable Git objects and metadata,
   dependencies, licenses, examples, wheel and sdist. The heuristic scanner is not
   an exhaustive privacy or provenance audit. Its inclusion list is not approval.
4. Build wheel and sdist from the fixed source. Record their SHA-256 digests, full
   member inventories and the exact build inputs in private release evidence.
5. Install the wheel into a new environment outside the checkout. Use its absolute
   interpreter in isolated mode; compare module origin/version/bytes with the
   selected wheel. No editable installation or source fallback is acceptable.
6. Exercise the generated capture/restore/materialization/operator chain and read
   back database contents, Git state, file bytes, modes and typed links. Record
   synthetic scope; no business service or real writer is started.
7. Reconcile all 26 offline requirements. Production adoption and a real two-host
   migration are separate requirements, not hidden prerequisites for this stage.
8. Present the concrete repository owner/name, visibility, license, commit, tag,
   release text, asset names/hashes and recovery path for public-action approval.

No command in this guide pushes, uploads or changes an active dependency lock.
Once upload is separately authorized, observe the remote state after uncertain
responses before retrying. Independently download published assets, check hashes
and install them outside the checkout. Local success alone is not remote delivery.

## Scope and rollback

The public tree includes generic Python modules, schemas, synthetic tests, selected
documentation and one fake deployment example. Private policy, host identities,
credentials, source archives, operation logs and deployment histories stay outside.
Exporting a new tree does not authorize rewriting an existing Git history.

Keep the prior exact distribution and deployment lock. An unaccepted new candidate
does not replace them. Package rollback does not automatically reverse a running
migration or revive an expired permit; uncertain runtime state needs a new manual
reconciliation with preserved original evidence.
