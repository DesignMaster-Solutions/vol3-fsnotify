# vol3-fsnotify: the pure part (no memory access): mask names, the user-visible masks and flags the kernel derives
# from a mark, the file handle show_mark_fhandle() prints, and the exact fdinfo text of fs/notify/fdinfo.c.
# Copyright 2026 Alan De Bortolo, Design Master Solutions LLC. Licensed under the Volatility Software License 1.0.
# Sources: include/uapi/linux/{inotify,fanotify}.h, include/linux/fsnotify_backend.h, include/linux/fanotify.h,
# fs/notify/{fdinfo.c,inotify/inotify.h,fanotify/fanotify.h}, fs/exportfs/expfs.c, mm/shmem.c of 5.10.223, 6.1.190
# and 6.12.115 (identical in what is used here unless a comment says otherwise).

import struct
from typing import Dict, Iterable, List, Optional, Tuple

IN_FLAGS = {  # include/uapi/linux/inotify.h
    0x00000001: "IN_ACCESS", 0x00000002: "IN_MODIFY", 0x00000004: "IN_ATTRIB", 0x00000008: "IN_CLOSE_WRITE",
    0x00000010: "IN_CLOSE_NOWRITE", 0x00000020: "IN_OPEN", 0x00000040: "IN_MOVED_FROM", 0x00000080: "IN_MOVED_TO",
    0x00000100: "IN_CREATE", 0x00000200: "IN_DELETE", 0x00000400: "IN_DELETE_SELF", 0x00000800: "IN_MOVE_SELF",
    0x00002000: "IN_UNMOUNT", 0x00004000: "IN_Q_OVERFLOW", 0x00008000: "IN_IGNORED", 0x01000000: "IN_ONLYDIR",
    0x02000000: "IN_DONT_FOLLOW", 0x04000000: "IN_EXCL_UNLINK", 0x10000000: "IN_MASK_CREATE",
    0x20000000: "IN_MASK_ADD", 0x40000000: "IN_ISDIR", 0x80000000: "IN_ONESHOT",
}
FAN_EVENTS = {  # include/uapi/linux/fanotify.h, event bits (same values as the kernel's FS_* bits)
    0x00000001: "FAN_ACCESS", 0x00000002: "FAN_MODIFY", 0x00000004: "FAN_ATTRIB", 0x00000008: "FAN_CLOSE_WRITE",
    0x00000010: "FAN_CLOSE_NOWRITE", 0x00000020: "FAN_OPEN", 0x00000040: "FAN_MOVED_FROM",
    0x00000080: "FAN_MOVED_TO", 0x00000100: "FAN_CREATE", 0x00000200: "FAN_DELETE", 0x00000400: "FAN_DELETE_SELF",
    0x00000800: "FAN_MOVE_SELF", 0x00001000: "FAN_OPEN_EXEC", 0x00004000: "FAN_Q_OVERFLOW",
    0x00008000: "FAN_FS_ERROR", 0x00010000: "FAN_OPEN_PERM", 0x00020000: "FAN_ACCESS_PERM",
    0x00040000: "FAN_OPEN_EXEC_PERM", 0x08000000: "FAN_EVENT_ON_CHILD", 0x10000000: "FAN_RENAME",
    0x40000000: "FAN_ONDIR",
}
FS_INTERNAL = {0x00002000: "FS_UNMOUNT", 0x08000000: "FS_EVENT_ON_CHILD"}  # bits the kernel adds to an inotify mark
FAN_INIT = {  # fanotify_init() flags; the class is the 0xc field
    0x00000001: "FAN_CLOEXEC", 0x00000002: "FAN_NONBLOCK", 0x00000010: "FAN_UNLIMITED_QUEUE",
    0x00000020: "FAN_UNLIMITED_MARKS", 0x00000040: "FAN_ENABLE_AUDIT", 0x00000080: "FAN_REPORT_PIDFD",
    0x00000100: "FAN_REPORT_TID", 0x00000200: "FAN_REPORT_FID", 0x00000400: "FAN_REPORT_DIR_FID",
    0x00000800: "FAN_REPORT_NAME", 0x00001000: "FAN_REPORT_TARGET_FID", 0x00002000: "FAN_REPORT_FD_ERROR",
    0x80000000: "FANOTIFY_UNPRIV",
}
FAN_CLASSES = {0x0: "FAN_CLASS_NOTIF", 0x4: "FAN_CLASS_CONTENT", 0x8: "FAN_CLASS_PRE_CONTENT"}
FAN_MARK_USER = {0x40: "FAN_MARK_IGNORED_SURV_MODIFY", 0x200: "FAN_MARK_EVICTABLE", 0x400: "FAN_MARK_IGNORE"}
OPEN_FLAGS = {0o1: "O_WRONLY", 0o2: "O_RDWR", 0o2000: "O_APPEND", 0o4000: "O_NONBLOCK", 0o10000: "O_DSYNC",
              0o100000: "O_LARGEFILE", 0o400000: "O_NOATIME", 0o2000000: "O_CLOEXEC"}

# include/linux/fsnotify_backend.h, struct fsnotify_mark.flags
MARK_ALIVE, MARK_ATTACHED = 0x0001, 0x0002
MARK_EXCL_UNLINK, MARK_IN_ONESHOT = 0x0010, 0x0020
MARK_IGNORED_SURV_MODIFY, MARK_NO_IREF, MARK_HAS_IGNORE_FLAGS = 0x0100, 0x0200, 0x0400
MARK_FLAGS = {MARK_ALIVE: "ALIVE", MARK_ATTACHED: "ATTACHED", MARK_EXCL_UNLINK: "EXCL_UNLINK",
              MARK_IN_ONESHOT: "IN_ONESHOT", MARK_IGNORED_SURV_MODIFY: "IGNORED_SURV_MODIFY",
              MARK_NO_IREF: "NO_IREF", MARK_HAS_IGNORE_FLAGS: "HAS_IGNORE_FLAGS", 0x0800: "HAS_FSID",
              0x1000: "WEAK_FSID"}

IN_ALL_EVENTS = 0x00000fff  # INOTIFY_USER_MASK in fs/notify/inotify/inotify.h
IN_EXCL_UNLINK, IN_ONESHOT = 0x04000000, 0x80000000
FAN_MARK_IGNORED_SURV_MODIFY, FAN_MARK_EVICTABLE, FAN_MARK_IGNORE = 0x40, 0x200, 0x400
# FANOTIFY_INIT_FLAGS: every fanotify_init() flag except FAN_ENABLE_AUDIT and the internal FANOTIFY_UNPRIV.
# 6.12 adds FAN_REPORT_FD_ERROR (0x2000), which older kernels refuse at fanotify_init(), so one mask fits all three.
FANOTIFY_INIT_FLAGS = 0x00003fbf
FAN_PERM_EVENTS = 0x00070000
# fanotify_perm_event.state (fs/notify/fanotify/fanotify.h) and .response (FAN_ALLOW/FAN_DENY, 0 = not answered)
PERM_STATES = {0: "init", 1: "reported", 2: "answered", 3: "canceled"}
FAN_RESPONSES = {0: "none", 1: "FAN_ALLOW", 2: "FAN_DENY"}

# fsnotify_mark_connector.type (enum fsnotify_obj_type; the plugin reads the values from the ISF)
OBJ_INODE, OBJ_VFSMOUNT, OBJ_SB = 0, 1, 2
OBJ_NAMES = {OBJ_INODE: "inode", OBJ_VFSMOUNT: "mount", OBJ_SB: "sb"}

# include/linux/exportfs.h
FILEID_INO32_GEN, FILEID_INO64_GEN = 1, 0x81


class WalkError(Exception):
    """A kernel list or tree in the image does not end (smear or corruption)."""


def names(value: int, table: Dict[int, str], unknown: str = "0x{:x}") -> str:
    """'A|B|0x..' for the bits of value, in bit order; '-' for 0."""
    out = [n for bit, n in sorted(table.items()) if value & bit]
    rest = value & ~sum(table)
    if rest:
        out.append(unknown.format(rest))
    return "|".join(out) or "-"


def inotify_mask_names(mask: int) -> str:
    return names(mask, {**IN_FLAGS, **FS_INTERNAL})


def fanotify_mask_names(mask: int) -> str:
    return names(mask, FAN_EVENTS)


def mark_flag_names(flags: int) -> str:
    return names(flags, MARK_FLAGS)


def fan_class(flags: int) -> str:
    return FAN_CLASSES.get(flags & 0xc, f"class 0x{flags & 0xc:x}")


def fan_init_names(flags: int) -> str:
    return "|".join([fan_class(flags)] + [n for n in [names(flags & ~0xc, FAN_INIT)] if n != "-"])


def open_flag_names(f_flags: int) -> str:
    acc = {0: "O_RDONLY", 1: "O_WRONLY", 2: "O_RDWR"}.get(f_flags & 3, "O_ACCMODE")
    rest = names(f_flags & ~3, OPEN_FLAGS, "0o{:o}")
    return acc if rest == "-" else f"{acc}|{rest}"


def inotify_user_mask(mask: int, flags: int) -> int:
    """inotify_mark_user_mask(): the mask /proc/<pid>/fdinfo shows and inotify_add_watch() was asked for."""
    out = mask & IN_ALL_EVENTS
    if flags & MARK_EXCL_UNLINK:
        out |= IN_EXCL_UNLINK
    if flags & MARK_IN_ONESHOT:
        out |= IN_ONESHOT
    return out


def fanotify_mark_user_flags(flags: int) -> int:
    """fanotify_mark_user_flags(): the mflags field of fdinfo."""
    out = 0
    if flags & MARK_IGNORED_SURV_MODIFY:
        out |= FAN_MARK_IGNORED_SURV_MODIFY
    if flags & MARK_NO_IREF:
        out |= FAN_MARK_EVICTABLE
    if flags & MARK_HAS_IGNORE_FLAGS:
        out |= FAN_MARK_IGNORE
    return out


def file_handle(export_op: str, ino: int, gen: int, fid_api: bool) -> Optional[Tuple[int, bytes]]:
    """(handle_type, handle bytes) that show_mark_fhandle() prints for an inode, or None when it prints nothing.

    export_op is what the inode's super_block.s_export_op points to: "" (NULL), "shmem_export_ops" (tmpfs,
    devtmpfs, the initramfs rootfs) or another symbol name. fid_api is True on kernels whose fdinfo.c calls
    exportfs_encode_fid() (6.6+), False on the exportfs_encode_inode_fh(..., NULL) kernels (5.10, 6.1).
    Raises NotImplementedError for an encode_fh this module does not reproduce."""
    if export_op == "shmem_export_ops":  # shmem_encode_fh(): generation, ino low, ino high; FILEID_INO32_GEN
        return FILEID_INO32_GEN, struct.pack("<III", gen & 0xffffffff, ino & 0xffffffff, (ino >> 32) & 0xffffffff)
    if not export_op:
        if fid_api:  # exportfs_encode_ino64_fid()
            return FILEID_INO64_GEN, struct.pack("<QI", ino, gen & 0xffffffff)
        return FILEID_INO32_GEN, struct.pack("<II", ino & 0xffffffff, gen & 0xffffffff)  # export_encode_fh()
    raise NotImplementedError(export_op)


def fhandle_text(fh: Optional[Tuple[int, bytes]]) -> str:
    if fh is None:
        return ""
    kind, raw = fh
    return f"fhandle-bytes:{len(raw):x} fhandle-type:{kind:x} f_handle:{raw.hex()}"


def inotify_fdinfo(wd: int, ino: int, sdev: int, mask: int, flags: int, fh: Optional[Tuple[int, bytes]]) -> str:
    """inotify_fdinfo() in fs/notify/fdinfo.c (the line ends with a space before the handle, kept as is)."""
    return (f"inotify wd:{wd:x} ino:{ino:x} sdev:{sdev:x} mask:{inotify_user_mask(mask, flags):x} ignored_mask:0 "
            + fhandle_text(fh))


def fanotify_fdinfo_header(group_flags: int, f_flags: int) -> str:
    return f"fanotify flags:{group_flags & FANOTIFY_INIT_FLAGS:x} event-flags:{f_flags:x}"


def fanotify_fdinfo(kind: int, mark_flags: int, mask: int, ignore_mask: int, ino: int = 0, sdev: int = 0,
                    mnt_id: int = 0, fh: Optional[Tuple[int, bytes]] = None) -> Optional[str]:
    """fanotify_fdinfo() in fs/notify/fdinfo.c for one mark; None for a connector type it skips."""
    mflags = fanotify_mark_user_flags(mark_flags)
    if kind == OBJ_INODE:
        return (f"fanotify ino:{ino:x} sdev:{sdev:x} mflags:{mflags:x} mask:{mask:x} ignored_mask:{ignore_mask:x} "
                + fhandle_text(fh))
    if kind == OBJ_VFSMOUNT:
        return f"fanotify mnt_id:{mnt_id:x} mflags:{mflags:x} mask:{mask:x} ignored_mask:{ignore_mask:x}"
    if kind == OBJ_SB:
        return f"fanotify sdev:{sdev:x} mflags:{mflags:x} mask:{mask:x} ignored_mask:{ignore_mask:x}"
    return None


def dev_text(kdev: int) -> str:
    """Kernel dev_t (MAJOR << 20 | MINOR) as 'major:minor'."""
    return f"{kdev >> 20}:{kdev & 0xfffff}"


def huge_encode_dev(kdev: int) -> int:
    """new_encode_dev(): the st_dev value user space sees (stat %D) for a kernel dev_t."""
    major, minor = kdev >> 20, kdev & 0xfffff
    return (minor & 0xff) | (major << 8) | ((minor & ~0xff) << 12)


def walk_list(head: int, first: int, next_of, limit: int = 1 << 20) -> Iterable[int]:
    """Addresses of the list_head entries of a circular kernel list, head excluded; raises WalkError on a loop."""
    seen = set()
    node = first
    while node and node != head:
        if node in seen or len(seen) >= limit:
            raise WalkError(f"list at {head:#x} does not return to its head")
        seen.add(node)
        yield node
        node = next_of(node)


def parse_fdinfo(lines: Iterable[str]) -> List[str]:
    """The inotify/fanotify lines of a /proc/<pid>/fdinfo/<fd> text, without the generic pos/flags/mnt_id/ino."""
    return [x.rstrip("\r\n") for x in lines if x.startswith(("inotify ", "fanotify "))]
