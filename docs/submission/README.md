# Submission package: Volatility Plugin Contest 2026

Status: SENT on 2026-12-01 by the Impressora (R888) to contest@volatilityfoundation.org (Spark 127077), after
checking 39 tests per kernel, the mutation run, tag v1.0.0 (28733e7) and CI. Do not send again.

Rules: https://volatilityfoundation.org/volatility-plugin-contest/ (deadline 31 December 2026; earlier submissions
are preferred when entries are similar). Several submissions by the same author are accepted as separate entries;
`email.txt` says this one is separate from vol3-io-uring, vol3-cbpf and vol3-keyring.

## Checklist before sending

- [ ] `git pull`; `.venv/bin/pytest tests` green on the three samples (commands in README "Validation"); CI green
- [ ] `tests/sabotage.py` on each kernel: every sabotage caught or proven equivalent on that kernel, and each one
      caught on at least one kernel; `tests/run_mutmut.sh` survivors reviewed (logs in the v1.0.0 release notes)
- [ ] Release v1.0.0 assets download and match `SHA256SUMS` (`sample/fetch.sh` does both)
- [ ] The ICLA is already on file with the Foundation (sent 2026-11-05 with the first entries); nothing to attach
      unless the Foundation asks again
- [ ] Send `email.txt` to contest@volatilityfoundation.org (if the sending account adds a signature, drop the
      closing lines of the txt)

## What goes in (contest requirements -> where)

| Requirement | Where |
|---|---|
| Source code | https://github.com/DesignMaster-Solutions/vol3-fsnotify (`plugins/linux/fsnotify.py`, `fsnotify_lib.py`), tag v1.0.0 |
| Memory samples | Release v1.0.0: `fsnotify-{5.10.0-32,6.1.0-54,6.12.115.deb13.1}-cloud-amd64.elf.zst`, the three ISFs `*.json.xz`, `SHA256SUMS`; rebuildable with `sample/build_sample.sh` |
| How to use | README.md ("Install and run", "Output formats", "Troubleshooting") and docs/usage.md (real output on the three kernels) |
| Write-up | docs/writeup.md |
| ICLA | on file since 2026-11-05 |
