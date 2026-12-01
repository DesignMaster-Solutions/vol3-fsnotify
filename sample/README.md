# Memory samples

Three dumps of the same benign guest: Debian 12 `6.1.0-54-cloud-amd64` (6.1.190-1), Debian 13
`6.12.115+deb13.1-cloud-amd64` (6.12.115-2) and Debian 11 `5.10.0-32-cloud-amd64` (5.10.223-1). The dumps and their
ISFs are assets of release v1.0.0 (`fetch.sh` downloads them and checks every sha256); the uncompressed sha256 are
in `expected/fsnotify-<kernel>.elf.sha256` and the ground truth the tests compare against is
`expected/serial-<kernel>.log` (the `TRUTH` lines).

## What the guest runs

`guest/init` is PID 1 of an Alpine 3.20 userland with `inotify-tools`. It creates a few files under `/srv`, mounts a
4 MiB tmpfs on `/mnt/data`, and starts `guest/fsn_demo.c` in these roles (and `inotifywait`). Nothing reads secrets
or talks to the network; the only processes kept waiting are the two `fsn-opener`s the guard holds on purpose.

| Process | What it does |
|---|---|
| `fsn-files` | inotify: `/etc/passwd` (`IN_MODIFY|IN_ATTRIB|IN_CLOSE_WRITE`), `/srv/watched` (directory events, `IN_ONLYDIR|IN_EXCL_UNLINK`), `/srv/watched/once` (`IN_ONESHOT`), `/srv/watched/notes` (`IN_MODIFY`, then `IN_ATTRIB|IN_MASK_ADD`), `/srv/watched/removed` (then `inotify_rm_watch`), `/srv/doomed` (then unlinked), `/proc/sys/kernel/hostname`; then creates, renames and deletes `new-report.txt` and appends to `notes`, never reading the queue |
| `fsn-second` | a second inotify group on `/srv/watched` (`IN_ALL_EVENTS`) and `/etc`; starts after those events, so its queue is empty |
| `fsn-inflight` | inotify on `/srv/inflight`, sends the fd to itself over a unix datagram socket (`SCM_RIGHTS`) and closes it: the group lives with no fd in any task |
| `inotifywait` | `inotifywait -q -m -r -e modify,create,delete,move /etc`: one watch per directory of `/etc` |
| `fsn-fanotify` | `fanotify_init(FAN_CLASS_NOTIF|FAN_CLOEXEC|FAN_NONBLOCK)`: mount mark on `/mnt/data` (`FAN_OPEN|FAN_CLOSE_WRITE`), filesystem mark (`FAN_MODIFY`), inode ignore mark on `quiet.log` (`FAN_OPEN`, `FAN_MARK_IGNORED_SURV_MODIFY`); writes two files and never reads |
| `fsn-guard` | `fanotify_init(FAN_CLASS_CONTENT|FAN_CLOEXEC)`, `FAN_OPEN_PERM` on `guarded` and `held`; answers `FAN_ALLOW`, but on `held` it sleeps an hour first (then allows) |
| `fsn-opener` x3 | opens `guarded` (allowed), `held` (read by the guard, not answered: waits in `D`), `guarded` again (not read yet, since the guard is busy: waits in `D`) |

Then the guest prints `ps`, `/proc/<pid>/fdinfo/<fd>` of every `anon_inode:inotify` and `anon_inode:[fanotify]` fd,
`stat` of every path (`ino`, `dev` in `stat %D` encoding) and every directory under `/etc`, `/proc/self/mountinfo`
and the state of the openers, and `GUEST_READY_FOR_DUMP`. Each role also prints what it did (`TRUTH watch`,
`fanmark`, `permevent`, ...).

## Rebuilding

Requirements: Docker with linux/amd64 emulation. QEMU runs in TCG mode (no KVM); `-cpu max,la57=off` because the
kernel is built with `X86_5LEVEL=y` and Volatility needs 4-level paging in the dump.

```
./build_sample.sh        # 6.1, writes work/: fsnotify-<KVER>.elf, serial-<KVER>.log, isf/linux/<KVER>.json.xz
WORK=$PWD/work-6.12 SUITE=trixie KVER=6.12.115+deb13.1-cloud-amd64 ./build_sample.sh
WORK=$PWD/work-5.10 SUITE=bullseye TOOLS_SUITE=bookworm KVER=5.10.0-32-cloud-amd64 ./build_sample.sh
```

The builder downloads the Debian kernel and its `-dbg` package and runs dwarf2json once per work dir; files already
there (`vmlinuz-*`, `vmlinux-*`, `isf/linux/*.json.xz`) are reused. For 5.10 the QEMU image is bookworm
(`TOOLS_SUITE`) and only the kernel comes from bullseye. PIDs, inode generations and the dump hash change on every
rebuild; the tests read them from the serial log.
