# Contributing

Use Python 3.11+ and synthetic fixtures only. There are no runtime dependencies.

```sh
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

Write a failing behavior test before implementation, observe its failure, then
run it and the regression suite to green. Tests use real temporary files;
external operations must stay fake or command-only. Do not run a real OpenClaw
service during tests. Ubuntu and macOS CI run only the offline core.

Keep private deployment profiles, operation output and test-first evidence
outside this repository. Never add local paths, credentials, private receipts,
real archives/databases, named private fleets or imported private history.
Examples use placeholder paths and generic ids. Runtime outputs are not public
fixtures. Keep errors concise; never echo complete user-supplied documents.

Build and inspect wheel/sdist in isolated build tooling, install the wheel in a
clean environment, then run its CLI demo outside the checkout. Run the local
release allowlist check and separately inspect commit metadata/history and
third-party provenance. Do not claim unverified service/Channel/multi-host gates
passed. MIT is the candidate license; do not claim ownership of third-party
material. This project has no automatic publishing or upload workflow.
