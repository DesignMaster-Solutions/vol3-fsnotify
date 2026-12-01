# vol3-fsnotify

Volatility 3 plugins that recover **inotify and fanotify watches** from a Linux memory image:
which process is watching which file or directory, for which events, and with which permission
hooks. Entry to the 2026 Volatility Plugin Contest (separate from our io_uring, cBPF and keyring entries).

Status: work in progress. Landed: the memory samples (sample/, Debian 5.10.223, 6.1.190 and 6.12.115) and the
`--fdinfo` mode of `Inotify` and `Fanotify`, which reproduces `/proc/<pid>/fdinfo/<fd>` line for line on all three
(tests/test_fdinfo.py). Everything else below is still planned; this README changes as each piece lands with a test.

## Why
Watches are invisible on disk and in `ps`. In memory they answer questions an investigator asks:
- Which process was notified every time `/etc/shadow`, `~/.ssh/` or a browser profile changed?
- Which process holds a fanotify **permission** mark (`FAN_OPEN_PERM`, `FAN_ACCESS_PERM`) and can block
  or delay opens system-wide (EDR, antivirus, or something pretending to be one)?
- Which watches survive after the watching process hid itself from the task list?

No Volatility 3 plugin reads `fsnotify` today (plugin list of `framework/plugins/linux` checked 01/12/2026).

## Planned plugins
- `linux.fsnotify.Inotify`: per task and fd, every inotify watch: `wd`, inode, device, resolved path, mask
  (decoded `IN_*` names), ignored mask. A `--fdinfo` mode prints the exact text the kernel writes to
  `/proc/<pid>/fdinfo/<fd>` (`inotify wd:.. ino:.. sdev:.. mask:.. ignored_mask:..`), so the test diffs
  it line by line against what the live guest printed before the dump.
- `linux.fsnotify.Fanotify`: per fanotify group, class (notif/content/pre-content), flags, every mark
  (inode, mount or filesystem), masks, and the queued permission events still waiting for an answer.
- `linux.fsnotify.Marks`: the reverse view, from the inode/mount/superblock connectors, so a watch is found
  even when its owning task is no longer in the task list.

## Validation (planned)
Benign guest (Alpine, `inotifywait`/`fanotify` test program) watching known paths; the serial log carries
`/proc/<pid>/fdinfo/*` and the expected table; tests compare the plugin output with that truth on more than
one kernel (6.1, 6.12, 5.10). Mutation testing and sabotage runs as in our other entries.

License: see LICENSE.
