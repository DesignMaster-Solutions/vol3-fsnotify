# vol3-fsnotify: write-up

## Why

Linux tells user space about file-system activity through one kernel layer, `fsnotify`, with two system-call
families on top:

- **inotify** ([inotify(7)](https://man7.org/linux/man-pages/man7/inotify.7.html)): any user can watch files and
  directories they can read, for events such as open, modify, create, delete and rename. Desktop indexers, IDEs,
  `systemd.path` units, configuration reloaders and `inotifywait -m` (a one-line file monitor) use it.
- **fanotify** ([fanotify(7)](https://man7.org/linux/man-pages/man7/fanotify.7.html)): "notification and
  interception of filesystem events. Use cases include virus scanning and hierarchical storage management." With
  `CAP_SYS_ADMIN` a listener marks a whole mount or filesystem, and with the permission classes it receives
  `FAN_OPEN_PERM` / `FAN_ACCESS_PERM` / `FAN_OPEN_EXEC_PERM` events that block the opener until it answers
  `FAN_ALLOW` or `FAN_DENY`. Application allow-listing (fapolicyd, [README](https://github.com/linux-application-whitelisting/fapolicyd))
  and on-access antivirus scanners are built this way.

For an investigator this is the "who was watching what" layer of a Linux host: which process learns about every
change to `/etc/shadow`, an SSH directory or a browser profile; which process can veto every `open()` on a
filesystem; what was happening under a watch just before the image was taken. From a live shell the answer is
scattered over `/proc/<pid>/fdinfo/<fd>` (one fd at a time, inode numbers only) and nothing at all shows the events
still queued or the permission decisions in flight. In memory it is all there.

Volatility 3 had no plugin for it: none of the plugins under
[`volatility3/framework/plugins/linux`](https://github.com/volatilityfoundation/volatility3/tree/develop/volatility3/framework/plugins/linux)
(develop, checked 2026-12-01) reads `fsnotify_group` or `fsnotify_mark`; `linux.lsof` shows the fd as
`anon_inode:inotify` and stops there.

## What the plugins show

- `linux.fsnotify.Inotify`: every watch per task and fd, with path; `--fdinfo` prints the kernel's own fdinfo text;
  `--events` the queued events (name, rename cookie).
- `linux.fsnotify.Fanotify`: every fanotify group with class and flags, its marks, its queued events and the
  permission events read by the listener and not answered yet, each with the PID of the process that caused it.
- `linux.fsnotify.Marks`: every mark reached from the superblocks, with the owner group and the tasks holding it.

Real output on the three kernels: [usage.md](usage.md).

## Design

1. **Recognise the fd the way the kernel does.** An inotify or fanotify fd is an anonymous-inode file whose `f_op`
   is `inotify_fops` / `fanotify_fops` and whose `private_data` is the `struct fsnotify_group`. The plugins compare
   `file.f_op` with the two symbols instead of matching the `anon_inode:` name.
2. **Group to marks to object.** `group->marks_list` links the group's `fsnotify_mark`s through `g_list`, newest
   first, which is also the order `fdinfo` prints. A mark's `connector` says what it is attached to (`type`, enum
   `fsnotify_obj_type` read from the ISF) and where (`obj`). The one layout difference that matters between the
   kernels tested: on 5.10 and 6.1 `connector->obj` points at the `fsnotify_connp_t` field *inside* the inode,
   `struct mount` or superblock (`container_of` in `fsnotify_conn_inode()`), on 6.12 at the object itself (and for
   mounts at the `vfsmount` inside `struct mount`). The plugin tells them apart from the ISF (pointer-to-pointer
   versus `void *`), not from the version string.
3. **Reproduce `fs/notify/fdinfo.c`, not paraphrase it.** `fsnotify_lib.py` is a pure module that rebuilds each line
   from the numbers: `inotify_mark_user_mask()` (the mask the user asked for: `IN_ALL_EVENTS` bits plus
   `IN_EXCL_UNLINK`/`IN_ONESHOT` from the mark flags, without the `FS_EVENT_ON_CHILD`/`FS_UNMOUNT` bits the kernel
   adds), `fanotify_mark_user_flags()`, `FANOTIFY_INIT_FLAGS`, and `show_mark_fhandle()`. The file handle is the
   subtle part: on 5.10 and 6.1 it is `exportfs_encode_inode_fh()`, which for a filesystem without export operations
   falls back to `FILEID_INO32_GEN` (ino, generation; 8 bytes) and for tmpfs calls `shmem_encode_fh()` (generation,
   ino low, ino high; 12 bytes). Since 6.5 the kernel calls `exportfs_encode_fid()`, whose fallback is
   `FILEID_INO64_GEN` (type `0x81`, 64-bit ino then generation). The sample watches files on both kinds (rootfs and
   tmpfs are shmem, `/proc/sys/kernel/hostname` is procfs) on both sides of that change, so all three encodings are
   checked against the kernel's own output.
4. **Paths from inodes.** A mark holds an inode, not a name. The plugin takes the inode's first dentry alias
   (`i_dentry` → `d_u.d_alias`) and the first mount of its superblock, and walks names up through mount points the
   way `prepend_path()` does. Volatility's `LinuxUtilities.do_get_path` needs a dentry *pointer object*, which an
   inode does not provide, so this one walker works from addresses; event paths (`struct path` in fanotify events)
   do go through `do_get_path`.
5. **Queued events.** `group->notification_list` holds `fsnotify_event`s, the first member of every event type.
   For inotify they are `inotify_event_info` (mask, wd, rename cookie, name). For fanotify the `type` bitfield says
   which container it is: `fanotify_path_event` (a `struct path`) or `fanotify_perm_event` (path, `state`,
   `response`, and the `fd` the listener got when it read it). Permission events move from `notification_list` to
   `fanotify_data.access_list` when read; the plugin lists both, so "queued" and "read but not answered" are
   distinguishable. The PID is `fanotify_event.pid` → `pid.numbers[0].nr`.
6. **The reverse view.** `Marks` does not start from tasks. It walks `super_blocks`, and on each superblock its own
   connector (`s_fsnotify_marks`, or on 6.12 `s_fsnotify_info->sb_marks`), every `struct mount` on `s_mounts`, and
   every inode on `s_inodes`, and reads the marks on each connector. Then it maps each mark's group to the tasks
   whose fd table holds it. Every mark in the system is found, including those of kernel users of fsnotify (named
   by their `fsnotify_ops` symbol) and those of groups no task holds.
7. **Bounded walks.** Every list walk stops with a `WalkError` on a loop or after 2^20 entries, and each fd,
   superblock or connector that fails to read is logged and skipped, so one smeared structure costs one row.

## Validation

The guest (`sample/guest/`) is an Alpine userland in QEMU (TCG, `-cpu max,la57=off`) on three Debian kernels
(5.10.223, 6.1.190, 6.12.115). It runs one small C program in six roles plus a real `inotifywait`:

| Process | What it sets up |
|---|---|
| `fsn-files` | inotify on a file (`/etc/passwd`), a directory with `IN_ONLYDIR|IN_EXCL_UNLINK`, an `IN_ONESHOT` watch, a watch extended with `IN_MASK_ADD`, a watch removed with `inotify_rm_watch()`, a watch on a file that is then deleted, a procfs file; then creates, renames and deletes a file and appends to another without reading the queue |
| `fsn-second` | a second inotify group on the same directory (two marks on one connector) and on `/etc` |
| `fsn-inflight` | an inotify group whose only fd is sent over a unix socket (`SCM_RIGHTS`) and then closed: alive, held by no task |
| `inotifywait -m -r /etc` | the real tool, 31 directory watches |
| `fsn-fanotify` | `FAN_CLASS_NOTIF`: a mount mark, a filesystem mark and an inode ignore mark with `FAN_MARK_IGNORED_SURV_MODIFY` on a tmpfs; writes that leave events queued |
| `fsn-guard` | `FAN_CLASS_CONTENT` with `FAN_OPEN_PERM` on two files; answers `FAN_ALLOW`, except that it holds the open of one file for an hour (then allows it), so one `fsn-opener` waits on an event it read and another on one it has not read yet |

Before the dump the guest prints `/proc/<pid>/fdinfo/<fd>` of every inotify and fanotify fd, `stat` of every path,
`mountinfo` and the openers' state (`D`). Nothing in it reads secrets or talks to the network.

What the tests establish (tests/): the `--fdinfo` text equals the kernel's, line for line and in order, on all
fds of all three kernels; each table row agrees with `stat` and with the masks the program asked for; removed
and deleted watches are absent and their `IN_IGNORED` events are in the queue; the 9 queued inotify events come
back in order with names and a matching rename cookie; the permission event the guard holds comes back from the
access list with the guard's event fd and the blocked opener's PID, and the other from the notification list;
notification events carry the PID of the writer and of the first opener; `Marks` finds every mark the two
task-based plugins find, plus the in-flight group. `tests/sabotage.py` plants defects one at a time (layout of the
connector, file-handle encoding and API version, mask and flag derivation, wd offset, device, list walk, path walk
across mounts, event names, PIDs, the access list, the superblock walk) and requires the tests to fail on each;
`tests/run_mutmut.sh` mutates `fsnotify_lib` (202 killed, 2 timeouts, 1 equivalent survivor). Both logs are in
the release notes.

## Limits

- **File handles in `--fdinfo`** are reproduced for `shmem_export_ops` (tmpfs, devtmpfs, the initramfs rootfs) and
  for filesystems without export operations. For ext4, xfs, btrfs and others the line is printed without the
  handle and a warning says so; the other fields are exact.
- **Paths** come from the first dentry alias and the first mount of the superblock. A file reachable through
  several mounts or bind mounts gets one of its paths; an inode whose dentries were pruned from the dcache gets no
  path (inode and device remain). Paths are relative to init's root, not to the watcher's mount namespace.
- **fanotify FID events** (`FAN_REPORT_FID` groups) are listed with their type and PID; the file handle they carry
  is not decoded into a path. **Overflow** events are skipped.
- **Groups held by no task** are shown with `Holders -`. The plugin does not say where the reference lives (in the
  sample it is an `SCM_RIGHTS` message in a unix socket queue).
- Tested on x86-64 Debian kernels 5.10.223, 6.1.190 and 6.12.115 with Volatility 3 2.28.2. Kernels before 5.10
  (different `fsnotify_mark` flag values and connector layout) are untested.
