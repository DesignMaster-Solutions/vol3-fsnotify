"""fsnotify_lib on its own: no memory sample needed (the serial logs in sample/expected are enough)."""
import glob
import os
import re
import struct

import pytest

import fsnotify_lib as L
from conftest import ROOT

SERIALS = sorted(glob.glob(os.path.join(ROOT, "sample", "expected", "serial-*.log")))


def fdinfo_lines(serial):
    out = []
    for x in open(serial, encoding="utf-8", errors="replace"):
        m = re.match(r"TRUTH fdinfo pid=\d+ fd=\d+ ((?:inotify|fanotify) .*)$", x.rstrip("\r\n"))
        if m:
            out.append(m.group(1))
    return out


def fields(line):
    return dict(re.findall(r"([\w-]+):([0-9a-f]+)", line))


def handle(f):
    """(type, bytes) back from the fhandle-* fields of an fdinfo line."""
    if "f_handle" not in f:
        return None
    raw = bytes.fromhex(f["f_handle"])
    assert len(raw) == int(f["fhandle-bytes"], 16)
    return int(f["fhandle-type"], 16), raw


def ino_gen(fh, ino):
    """i_generation from a handle the kernel printed, checking the ino it also carries."""
    kind, raw = fh
    if kind == L.FILEID_INO64_GEN:
        i, gen = struct.unpack("<QI", raw)
        return "", gen, i
    if len(raw) == 12:
        gen, lo, hi = struct.unpack("<III", raw)
        return "shmem_export_ops", gen, lo | hi << 32
    i, gen = struct.unpack("<II", raw)
    return "", gen, i


@pytest.mark.parametrize("serial", SERIALS, ids=os.path.basename)
def test_every_inotify_line_of_the_serial_rebuilt(serial):
    """Each line the kernel printed is rebuilt from its numbers: format, field order, hex, spaces, the handle."""
    n = 0
    fid = "6.12" in serial
    for line in fdinfo_lines(serial):
        if not line.startswith("inotify "):
            continue
        f = fields(line)
        fh = handle(f)
        export_op, gen, ino = ino_gen(fh, int(f["ino"], 16))
        assert ino == int(f["ino"], 16)
        mask = int(f["mask"], 16)
        flags = (L.MARK_EXCL_UNLINK if mask & L.IN_EXCL_UNLINK else 0) | (L.MARK_IN_ONESHOT if mask & L.IN_ONESHOT else 0)
        kernel_mask = (mask & L.IN_ALL_EVENTS) | 0x08000000 | 0x2000  # FS_EVENT_ON_CHILD and FS_UNMOUNT never shown
        assert L.file_handle(export_op, ino, gen, fid) == fh
        assert L.inotify_fdinfo(int(f["wd"], 16), ino, int(f["sdev"], 16), kernel_mask, flags, fh) == line
        n += 1
    assert n >= 38


@pytest.mark.parametrize("serial", SERIALS, ids=os.path.basename)
def test_every_fanotify_line_of_the_serial_rebuilt(serial):
    fid = "6.12" in serial
    kinds = set()
    for line in fdinfo_lines(serial):
        f = fields(line)
        if line.startswith("fanotify flags:"):
            assert L.fanotify_fdinfo_header(int(f["flags"], 16), int(f["event-flags"], 16)) == line
            continue
        if not line.startswith("fanotify "):
            continue
        mflags = int(f["mflags"], 16)
        flags = (L.MARK_IGNORED_SURV_MODIFY if mflags & 0x40 else 0)
        mask, ign = int(f["mask"], 16), int(f["ignored_mask"], 16)
        if "ino" in f:
            fh = handle(f)
            export_op, gen, ino = ino_gen(fh, int(f["ino"], 16))
            assert L.file_handle(export_op, ino, gen, fid) == fh
            got = L.fanotify_fdinfo(L.OBJ_INODE, flags, mask, ign, ino=ino, sdev=int(f["sdev"], 16), fh=fh)
            kinds.add("inode")
        elif "mnt_id" in f:
            got = L.fanotify_fdinfo(L.OBJ_VFSMOUNT, flags, mask, ign, mnt_id=int(f["mnt_id"], 16))
            kinds.add("mount")
        else:
            got = L.fanotify_fdinfo(L.OBJ_SB, flags, mask, ign, sdev=int(f["sdev"], 16))
            kinds.add("sb")
        assert got == line
    assert kinds == {"inode", "mount", "sb"}


def test_detached_or_unknown_connector_prints_nothing():
    assert L.fanotify_fdinfo(3, 0, 1, 0) is None
    assert L.fanotify_fdinfo(-1, 0, 1, 0) is None


def test_fdinfo_header_masks_audit_and_unpriv():
    assert L.fanotify_fdinfo_header(0x40 | 0x80000000 | 0x5, 0x8000) == "fanotify flags:5 event-flags:8000"
    assert L.fanotify_fdinfo_header(0x3fbf, 0) == "fanotify flags:3fbf event-flags:0"


def test_inotify_user_mask():
    assert L.inotify_user_mask(0x0fff | 0x08000000 | 0x2000, 0) == 0x0fff
    assert L.inotify_user_mask(0x1000, 0) == 0  # bits above IN_ALL_EVENTS never shown
    assert L.inotify_user_mask(0x2, L.MARK_EXCL_UNLINK) == 0x04000002
    assert L.inotify_user_mask(0x2, L.MARK_IN_ONESHOT) == 0x80000002
    assert L.inotify_user_mask(0x2, L.MARK_ALIVE | L.MARK_ATTACHED) == 0x2


def test_fanotify_mark_user_flags():
    assert L.fanotify_mark_user_flags(0) == 0
    assert L.fanotify_mark_user_flags(L.MARK_IGNORED_SURV_MODIFY) == 0x40
    assert L.fanotify_mark_user_flags(L.MARK_NO_IREF) == 0x200
    assert L.fanotify_mark_user_flags(L.MARK_HAS_IGNORE_FLAGS) == 0x400
    assert L.fanotify_mark_user_flags(0x0733) == 0x640


def test_file_handles():
    big = 0x1_0000_0002
    assert L.file_handle("shmem_export_ops", big, 7, False) == (1, struct.pack("<III", 7, 2, 1))
    assert L.file_handle("shmem_export_ops", big, 7, True) == (1, struct.pack("<III", 7, 2, 1))
    assert L.file_handle("", big, 7, False) == (1, struct.pack("<II", 2, 7))
    assert L.file_handle("", big, 0x1_0000_0007, True) == (0x81, struct.pack("<QI", big, 7))
    with pytest.raises(NotImplementedError):
        L.file_handle("ext4_export_ops", 1, 1, False)


def test_fhandle_text():
    assert L.fhandle_text(None) == ""
    assert L.fhandle_text((0x81, b"\x01\xff")) == "fhandle-bytes:2 fhandle-type:81 f_handle:01ff"


def test_inotify_line_without_handle_keeps_the_kernel_space():
    assert L.inotify_fdinfo(1, 2, 3, 4, 0, None) == "inotify wd:1 ino:2 sdev:3 mask:4 ignored_mask:0 "


def test_names():
    assert L.names(0, L.IN_FLAGS) == "-"
    assert L.names(0x3, L.IN_FLAGS) == "IN_ACCESS|IN_MODIFY"
    assert L.names(0x1001, L.IN_FLAGS) == "IN_ACCESS|0x1000"
    assert L.inotify_mask_names(0x08002000) == "FS_UNMOUNT|FS_EVENT_ON_CHILD"
    assert L.fanotify_mask_names(0x10020) == "FAN_OPEN|FAN_OPEN_PERM"
    assert L.mark_flag_names(0x23) == "ALIVE|ATTACHED|IN_ONESHOT"


def test_fanotify_init_and_open_flags():
    assert L.fan_class(0x5) == "FAN_CLASS_CONTENT" and L.fan_class(0xc) == "class 0xc"
    assert L.fan_init_names(0x3) == "FAN_CLASS_NOTIF|FAN_CLOEXEC|FAN_NONBLOCK"
    assert L.fan_init_names(0x8) == "FAN_CLASS_PRE_CONTENT"
    assert L.fan_init_names(0x204) == "FAN_CLASS_CONTENT|FAN_REPORT_FID"
    assert L.open_flag_names(0o100000) == "O_RDONLY|O_LARGEFILE"
    assert L.open_flag_names(0o2) == "O_RDWR"
    assert L.open_flag_names(0o1 | 0o2000) == "O_WRONLY|O_APPEND"
    assert L.open_flag_names(0o3 | 0o40) == "O_ACCMODE|0o40"


@pytest.mark.parametrize("serial", SERIALS, ids=os.path.basename)
def test_device_numbers_against_stat(serial):
    """fdinfo sdev is the kernel dev_t; stat %D is the user-space encoding: both name the same device."""
    lines = open(serial, encoding="utf-8", errors="replace").read().splitlines()
    sdev = {int(f["ino"], 16): int(f["sdev"], 16) for f in map(fields, fdinfo_lines(serial)) if "ino" in f}
    n = 0
    for x in lines:
        m = re.match(r"TRUTH stat ino=(\d+) dev=([0-9a-f]+) ", x)
        if m and int(m.group(1)) in sdev:
            assert L.huge_encode_dev(sdev[int(m.group(1))]) == int(m.group(2), 16)
            n += 1
    assert n >= 8


def test_huge_encode_dev_and_dev_text():
    assert L.huge_encode_dev(8 << 20 | 1) == 0x801
    assert L.huge_encode_dev(259 << 20 | 0x12345) == 0x45 | 259 << 8 | 0x12300 << 12
    assert L.dev_text(259 << 20 | 0x12345) == "259:74565"


def test_walk_list():
    nxt = {10: 20, 20: 30, 30: 1}
    assert list(L.walk_list(1, 10, nxt.get)) == [10, 20, 30]
    assert list(L.walk_list(1, 1, nxt.get)) == []
    assert list(L.walk_list(1, 0, nxt.get)) == []
    with pytest.raises(L.WalkError):
        list(L.walk_list(1, 10, {10: 20, 20: 10}.get))
    with pytest.raises(L.WalkError):
        list(L.walk_list(1, 10, nxt.get, limit=2))
    assert list(L.walk_list(1, 10, nxt.get, limit=3)) == [10, 20, 30]


def test_parse_fdinfo():
    text = ["pos:\t0\n", "flags:\t02004000\n", "inotify wd:1 ino:2 sdev:3 mask:4 ignored_mask:0 \r\n",
            "fanotify flags:0 event-flags:0\n"]
    assert L.parse_fdinfo(text) == ["inotify wd:1 ino:2 sdev:3 mask:4 ignored_mask:0 ", "fanotify flags:0 event-flags:0"]


def test_mutation_survivors_of_the_first_run():
    """Cases added after tests/run_mutmut.sh found them uncovered (2026-12-01)."""
    assert L.fan_class(0x5) == "FAN_CLASS_CONTENT" and L.fan_class(0xd) == "class 0xc"
    big = 0x8000_0000_0000_0001
    assert L.file_handle("", big, 0xffffffff, True) == (0x81, struct.pack("<QI", big, 0xffffffff))
    assert L.file_handle("", 0xffffffff, 0x80000000, False) == (1, bytes.fromhex("ffffffff00000080"))
    with pytest.raises(NotImplementedError, match="xfs_export_ops"):
        L.file_handle("xfs_export_ops", 1, 1, False)
    with pytest.raises(L.WalkError, match="0x1 does not return"):
        list(L.walk_list(1, 10, {10: 20, 20: 10}.get, limit=100))
    assert L.fanotify_fdinfo(L.OBJ_INODE, 0, 1, 0) == "fanotify ino:0 sdev:0 mflags:0 mask:1 ignored_mask:0 "
    assert L.fanotify_fdinfo(L.OBJ_VFSMOUNT, 0, 1, 0) == "fanotify mnt_id:0 mflags:0 mask:1 ignored_mask:0"
    assert L.fanotify_fdinfo(L.OBJ_SB, 0, 1, 0) == "fanotify sdev:0 mflags:0 mask:1 ignored_mask:0"
    assert L.parse_fdinfo(["inotify X\n"]) == ["inotify X"]
