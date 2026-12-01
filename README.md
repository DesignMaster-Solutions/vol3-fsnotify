# vol3-fsnotify: inotify watches and fanotify marks from Linux memory

Three Volatility 3 plugins that recover the kernel's file-system notification state (`fsnotify`: every
`inotify_add_watch()` and `fanotify_mark()` on the system) from a memory image: which process is told about which
file, directory, mount or whole filesystem, for which events, which events are still queued, and which process holds
a **permission** hook that can block opens. One mode prints the text the kernel itself writes to
`/proc/<pid>/fdinfo/<fd>`, so the output is diffed against a live system line by line.

Entry to the 2026 Volatility Plugin Contest, separate from our vol3-io-uring, vol3-cbpf and vol3-keyring entries.

| Plugin | What it shows |
|---|---|
| `linux.fsnotify.Inotify` | Per task and fd, every inotify watch: `wd`, inode, device, the path, the mask as `inotify_add_watch()` was asked for it (`IN_ONESHOT`, `IN_EXCL_UNLINK` included), and the number of events queued. `--fdinfo` prints the `inotify wd:.. ino:.. sdev:.. mask:.. ignored_mask:0 fhandle-bytes:.. fhandle-type:.. f_handle:..` lines exactly as `fs/notify/fdinfo.c` of that kernel would. `--events` lists the queued events nobody read yet: wd, `IN_*` mask, rename cookie and the file name. |
| `linux.fsnotify.Fanotify` | Per task and fd, every fanotify group: class (`FAN_CLASS_NOTIF`, `CONTENT`, `PRE_CONTENT`) and init flags, event `open()` flags, each mark (inode, mount or filesystem) with path, mask, ignore mask and mark flags, and every queued event with its path and the PID that caused it. Permission events are split into the ones still queued and the ones read by the listener and not answered yet (`state=reported response=none`, with the fd the listener got): the processes those block are waiting in `open()`. `--fdinfo` prints the kernel's `fanotify flags:.. event-flags:..` and per-mark lines. |
| `linux.fsnotify.Marks` | The reverse view: every mark attached to any inode, mount or superblock, found by walking `super_blocks` (inodes, mounts and the superblock itself), with the owning group (inotify, fanotify, or a kernel user such as dnotify or audit, named by its `fsnotify_ops`), the `wd` and the tasks that hold the group's fd. A group no task holds (`Holders -`) is found here and nowhere else. |

`--pid` restricts `Inotify` and `Fanotify` to some processes. All plugins take `-r json`.

## Forensic applications

| What the plugins recover | Why it matters |
|---|---|
| Which process watches which file or directory, with the full path and the exact event mask | A watch on `/etc/shadow`, `~/.ssh/`, a browser profile or a wallet directory tells who wanted to know, the moment it changed. `inotifywait -m` is a one-line file monitor available to any user. |
| fanotify **permission** marks (`FAN_OPEN_PERM`, `FAN_ACCESS_PERM`, `FAN_OPEN_EXEC_PERM`) and their owner | Such a group sees, and can deny or delay, every open on a file, mount or filesystem. That is how antivirus and EDR products work, and what something posing as one would use. |
| Permission events read and not answered, with the PID of the blocked opener | Explains processes stuck in `D` state in `open()`, and shows what the listener was deciding on at dump time. |
| Queued events nobody has read (`--events`, fanotify notification events) | A short history of what happened under a watch just before the dump: names created, renamed (with the cookie that pairs `IN_MOVED_FROM`/`IN_MOVED_TO`) and deleted, which process opened or wrote which file. |
| Watches that `/proc` no longer shows (the IN_IGNORED left by `inotify_rm_watch()` or by the deletion of the watched file) | The queue keeps the trace of a removed watch until it is read. |
| Marks of a group that no task holds an fd to (`Marks`, `Holders -`) | In the sample, an inotify fd sent over a unix socket and closed by its creator: the watch keeps working and is invisible to anything that lists open files. |
| `/proc/<pid>/fdinfo` text for every inotify and fanotify fd | Same format as the live system, so tools and analysts that already parse fdinfo can read memory. |

## Install and run

Requires Volatility 3 (tested with 2.28.2) and the kernel's ISF. Use the plugin directory with `-p`:

```
git clone https://github.com/DesignMaster-Solutions/vol3-fsnotify
vol -p vol3-fsnotify/plugins -s <isf dir> -f memory.elf linux.fsnotify.Inotify
vol -p vol3-fsnotify/plugins -s <isf dir> -f memory.elf linux.fsnotify.Inotify --fdinfo --pid 84
vol -p vol3-fsnotify/plugins -s <isf dir> -f memory.elf linux.fsnotify.Inotify --events
vol -p vol3-fsnotify/plugins -s <isf dir> -f memory.elf linux.fsnotify.Fanotify
vol -p vol3-fsnotify/plugins -s <isf dir> -f memory.elf linux.fsnotify.Marks
```

Or copy `plugins/linux/fsnotify.py` and `fsnotify_lib.py` into `volatility3/framework/plugins/linux/`. Real output on
the three kernels is in [docs/usage.md](docs/usage.md); how it works and what it does not do is in
[docs/writeup.md](docs/writeup.md).

## Output formats

- `Inotify`: `PID Process FD WD Inode Device Path Mask Queued Object`. `Device` is the kernel `major:minor` of the
  inode's superblock (`stat` shows the same device), `Mask` the user mask by name, `Queued` the group's `q_len`.
- `Inotify --fdinfo` and `Fanotify --fdinfo`: `PID Process FD Fdinfo`, one row per line the kernel prints after the
  generic `pos:/flags:/mnt_id:/ino:` lines, in the kernel's order (newest mark first). Inotify and fanotify inode
  lines keep the kernel's trailing space when the filesystem gives no file handle.
- `Inotify --events`: `PID Process FD WD Mask Cookie Name`, oldest event first.
- `Fanotify`: a tree per fd: the `group` row (`Mask` = class and init flags, `Detail` = event-flags and queue
  length), then one row per `inode|mount|sb mark` (`Mask`, `IgnoredMask`, `Path`, `Object` = inode/mnt_id, device,
  fs type, `Detail` = mark flags) and per `notification|access event` (`Object` = event type `PATH`/`PATH_PERM`/
  `FID`..., `Detail` = PID that caused it and, for permission events, state, response and the listener's fd).
- `Marks`: `Object Inode/MntID Device FsType Path Group GroupAddr WD Mask IgnoredMask Holders`; `Holders` is
  `pid:fd,...` or `-`.

## Validation

`sample/` builds benign guests (Alpine userland in QEMU, three Debian kernels: 5.10.223, 6.1.190, 6.12.115) that
create known watches and marks and print, before the dump, `/proc/<pid>/fdinfo/<fd>` of every inotify and fanotify fd,
`stat` of every watched path, `mountinfo`, the state of the blocked openers and what each process did. The tests
compare the plugins with that truth:

- `tests/test_fdinfo.py`: `--fdinfo` equals the kernel's fdinfo text, every line, in order, on every fd (5 fds,
  45+ lines per kernel, including file handles of tmpfs and procfs and the 6.12 `FILEID_INO64_GEN` handle).
- `tests/test_plugins.py`: paths and inodes of every watch against `stat`, masks against what was asked
  (`IN_MASK_ADD` merged), removed and deleted watches absent, the 31 watches of `inotifywait -r /etc`, the 9 queued
  events in order with names and the rename cookie, fanotify marks against every `fanotify_mark()` call, the
  permission event the listener holds (its fd, the opener's PID, both openers in `D`), notification events with the
  PID that caused each, and `Marks` agreeing with both plugins plus the one group no task holds.
- `tests/test_lib.py`: rebuilds every fdinfo line of the three serial logs from its numbers (format, handle encoding
  per filesystem and per kernel), device encodings against `stat`, masks, flags and the list walk. No sample needed.
- `tests/sabotage.py`: plants 19 defects in the plugin one at a time and requires the memory tests to fail on each
  (or the plugin output to be unchanged on that kernel). On 6.1: 16 caught, 3 equivalent there; the two 6.12-only
  branches (connector layout, file-handle API) are caught on 6.12; the 8-bit major/minor split changes nothing on
  these small device numbers and is caught by `test_lib.py`. `tests/run_mutmut.sh` (mutation testing of
  `fsnotify_lib`): 202 killed, 2 timeouts (endless-loop mutants of the list walk), 1 survivor that is equivalent
  (`out |=` to `out =` where `out` is still 0). Logs in the v1.0.0 release notes.

```
sample/fetch.sh                      # release samples + ISFs into sample/work*, sha256 checked
.venv/bin/pytest tests -rs
KVER=6.12.115+deb13.1-cloud-amd64 FSNOTIFY_WORK=$PWD/sample/work-6.12 .venv/bin/pytest tests -rs
KVER=5.10.0-32-cloud-amd64 FSNOTIFY_WORK=$PWD/sample/work-5.10 .venv/bin/pytest tests -rs
```

| Kernel | fdinfo lines equal | Table, events and reverse view |
|---|---|---|
| Debian 6.1.190 (`6.1.0-54-cloud-amd64`) | all | tested |
| Debian 6.12.115 (`6.12.115+deb13.1-cloud-amd64`) | all | tested |
| Debian 5.10.223 (`5.10.0-32-cloud-amd64`) | all | tested |

## Kernel structures used

`file.f_op` (compared with `inotify_fops`/`fanotify_fops`) and `file.private_data` (`struct fsnotify_group`);
`fsnotify_group`: `ops`, `marks_list`, `notification_list`, `q_len`, `overflow_event`, and in its anonymous union
`fanotify_data` (`flags`, `f_flags`, `access_list`); `fsnotify_mark`: `group`, `connector`, `mask`, `ignore_mask`,
`flags`, `g_list`, `obj_list`; `inotify_inode_mark.wd`; `fsnotify_mark_connector`: `type` (enum
`fsnotify_obj_type` read from the ISF), `obj` (a pointer to the `fsnotify_connp_t` inside the object on 5.10/6.1, to
the object itself on 6.12), `list`; `inode` (`i_ino`, `i_generation`, `i_sb`, `i_nlink`, `i_dentry`,
`i_fsnotify_marks`, `i_sb_list`); `super_block` (`s_dev`, `s_export_op`, `s_type`, `s_inodes`, `s_mounts`, `s_list`,
`s_fsnotify_marks` or, on 6.12, `s_fsnotify_info->sb_marks`); `mount` (`mnt`, `mnt_id`, `mnt_parent`,
`mnt_mountpoint`, `mnt_instance`, `mnt_fsnotify_marks`); `dentry` (`d_parent`, `d_name`, `d_u.d_alias`);
`inotify_event_info` (`mask`, `wd`, `sync_cookie`, `name_len`, `name`); `fanotify_event` (`mask`, `pid`, `type`
bitfield), `fanotify_path_event.path`, `fanotify_perm_event` (`path`, `state`, `response`, `fd`); `pid.numbers[0].nr`;
symbols `super_blocks`, `init_task`, `linux_banner`, `inotify_fops`, `fanotify_fops`.

## Troubleshooting

- **No rows.** No process has an inotify or fanotify fd (check `linux.lsof` for `anon_inode:inotify` /
  `anon_inode:[fanotify]`), or the fds are in processes filtered out by `--pid`. `Marks` still lists marks whose
  group no task holds.
- **`Path` empty.** The inode has no dentry left in the dcache (marks hold the inode, not its name) or its
  superblock has no mount. Inode, device and, in `--fdinfo`, the file handle are still exact.
- **`file handle of <ops> not reproduced` warning.** `--fdinfo` reproduces the handles of tmpfs/devtmpfs/rootfs
  (`shmem_export_ops`) and of filesystems without export operations (procfs, for one). For others (ext4, xfs,
  btrfs) the line is printed without the handle; every other field is still exact.
- **Symbol errors.** The ISF must match the kernel exactly (`vol banners.Banners` shows the banner). Build it with
  `dwarf2json linux --elf vmlinux-<version> --system-map System.map-<version>`; Debian ships the vmlinux in
  `linux-image-<version>-dbg`.
- **A paging error on a QEMU dump.** Dump with `-cpu ...,la57=off` (Volatility needs 4-level paging).

License: Volatility Software License 1.0 (see LICENSE.txt).
