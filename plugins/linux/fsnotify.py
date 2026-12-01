# vol3-fsnotify: inotify watches and fanotify marks from Linux memory.
#   linux.fsnotify.Inotify   every inotify watch of every task and fd (--fdinfo: the exact /proc/<pid>/fdinfo text;
#                            --events: the events queued and not read yet)
#   linux.fsnotify.Fanotify  every fanotify group: class and flags, its marks (inode, mount, filesystem) and its
#                            queued and pending permission events, with the process each event belongs to
#   linux.fsnotify.Marks     the reverse view: every mark attached to an inode, mount or superblock, found from the
#                            superblocks, with the group's owner (or none: a group no task holds an fd to)
# Copyright 2026 Alan De Bortolo, Design Master Solutions LLC. Licensed under the Volatility Software License 1.0.

import logging
import os
import re
import sys
from typing import Dict, Iterator, List, Optional, Tuple

from volatility3.framework import constants, exceptions, interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.objects import utility
from volatility3.framework.symbols import linux
from volatility3.plugins.linux import pslist

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fsnotify_lib as L  # noqa: E402

vollog = logging.getLogger(__name__)

MAX_NAME = 4096


def anon(obj, name: str):
    """obj.name, looking inside anonymous unions/structs (dwarf2json names them unnamed_field_N)."""
    if obj.has_member(name):
        return getattr(obj, name)
    for m in obj.vol.members:
        if m.startswith("unnamed_field"):
            sub = getattr(obj, m)
            try:
                return anon(sub, name)
            except AttributeError:
                continue
    raise AttributeError(f"{obj.vol.type_name} has no member {name}")


def anon_offset(type_obj, name: str) -> int:
    """Offset of a member of a struct template, looking inside anonymous unions/structs."""
    if type_obj.has_member(name):
        return type_obj.relative_child_offset(name)
    for m in type_obj.vol.members:
        if m.startswith("unnamed_field"):
            sub = type_obj.child_template(m)
            try:
                return type_obj.relative_child_offset(m) + anon_offset(sub, name)
            except AttributeError:
                continue
    raise AttributeError(name)


class Reader:
    """Reads fsnotify groups, marks, connectors and queued events into plain dicts."""

    def __init__(self, context: interfaces.context.ContextInterface, kernel_name: str):
        self.context = context
        self.kernel_name = kernel_name
        self.vmlinux = context.modules[kernel_name]
        self.table = self.vmlinux.symbol_table_name
        self.layer = context.layers[self.vmlinux.layer_name]
        self.inotify_fops = self._sym("inotify_fops")
        self.fanotify_fops = self._sym("fanotify_fops")
        self.obj_types = {v: k for k, v in self.vmlinux.get_enumeration("fsnotify_obj_type").choices.items()}
        self.version = self._version()
        self.fid_api = self.version >= (6, 5)  # show_mark_fhandle() calls exportfs_encode_fid() since 6.5
        mark_t = self.vmlinux.get_type("fsnotify_mark")
        self.g_list_off = mark_t.relative_child_offset("g_list")
        self.obj_list_off = mark_t.relative_child_offset("obj_list")
        conn_obj = anon_offset(self.vmlinux.get_type("fsnotify_mark_connector"), "obj")
        self.conn_obj_off = conn_obj
        # 5.10/6.1: connector->obj points to the fsnotify_connp_t inside the object; 6.12: to the object itself
        # (fsnotify_connp_t is a typedef of a pointer, so the ISF has pointer-to-pointer there, void * on 6.12)
        self.obj_is_connp = not str(self._conn_obj_subtype(
            self.vmlinux.get_type("fsnotify_mark_connector"))).endswith("void")
        self.event_types = {v: k for k, v in self.vmlinux.get_enumeration("fanotify_event_type").choices.items()}
        self._sym_names: Dict[int, str] = {}
        self._paths: Dict[int, str] = {}
        init = self.vmlinux.object_from_symbol("init_task")
        self.root = (init.fs.get_root_dentry(), init.fs.get_root_mnt())

    def _sym(self, name: str) -> int:
        return self.vmlinux.get_absolute_symbol_address(name)

    def _conn_obj_subtype(self, conn_t):
        for m in conn_t.vol.members:
            if m.startswith("unnamed_field"):
                sub = conn_t.child_template(m)
                if sub.has_member("obj"):
                    return sub.child_template("obj").vol.subtype.vol.type_name
        return conn_t.child_template("obj").vol.subtype.vol.type_name

    def _version(self) -> Tuple[int, int]:
        m = re.search(r"Linux version (\d+)\.(\d+)", self._banner())
        return (int(m.group(1)), int(m.group(2))) if m else (0, 0)

    def _banner(self) -> str:
        data = self.layer.read(self._sym("linux_banner"), 256, pad=True)
        return data.split(b"\0", 1)[0].decode("latin-1")

    def sym_name(self, addr: int) -> str:
        """Kernel symbol at an address (without the table prefix), '' if none."""
        if addr not in self._sym_names:
            found = list(self.vmlinux.get_symbols_by_absolute_location(addr)) if addr else []
            self._sym_names[addr] = found[0].split(constants.BANG)[-1] if found else ""
        return self._sym_names[addr]

    def obj(self, type_name: str, addr: int):
        return self.vmlinux.object(object_type=type_name, offset=addr, absolute=True)

    # ---- fds -------------------------------------------------------------------------------------------------
    def notify_fds(self, tasks) -> Iterator[Tuple[object, int, object, str]]:
        """(task, fd, file, 'inotify'|'fanotify') for every inotify/fanotify fd: file->f_op is the fops symbol."""
        for task in tasks:
            try:
                fds = linux.LinuxUtilities.files_descriptors_for_process(self.context, self.table, task, True)
                for fd, filp, _ in fds or ():
                    fop = int(filp.f_op)
                    if fop == self.inotify_fops:
                        yield task, fd, filp, "inotify"
                    elif fop == self.fanotify_fops:
                        yield task, fd, filp, "fanotify"
            except exceptions.InvalidAddressException as e:
                vollog.info(f"pid {task.pid}: {e}")

    def group_of(self, filp):
        return self.obj("fsnotify_group", int(filp.private_data))

    def owners(self, tasks) -> Dict[int, List[str]]:
        """{group address: ['pid:fd', ...]} for every inotify/fanotify fd in the task list."""
        out: Dict[int, List[str]] = {}
        for task, fd, filp, _ in self.notify_fds(tasks):
            out.setdefault(int(filp.private_data), []).append(f"{int(task.pid)}:{fd}")
        return out

    # ---- marks -----------------------------------------------------------------------------------------------
    def group_marks(self, group) -> List[int]:
        """fsnotify_mark addresses on group->marks_list, in list order (newest first: fsnotify_add_mark_list)."""
        head = group.marks_list.vol.offset
        return [a - self.g_list_off for a in
                L.walk_list(head, int(group.marks_list.next), lambda n: int(self.obj("list_head", n).next))]

    def connector_marks(self, conn_addr: int) -> List[int]:
        conn = self.obj("fsnotify_mark_connector", conn_addr)
        out, node, seen = [], int(conn.list.first), set()
        while node:
            if node in seen or len(seen) > 1 << 20:
                raise L.WalkError(f"connector {conn_addr:#x} mark list loops")
            seen.add(node)
            out.append(node - self.obj_list_off)
            node = int(self.obj("hlist_node", node).next)
        return out

    def connector_object(self, conn_addr: int) -> Tuple[str, int]:
        """('inode'|'mount'|'sb'|'detached'|..., address of struct inode / struct mount / struct super_block)."""
        conn = self.obj("fsnotify_mark_connector", conn_addr)
        kind = self.obj_types.get(int(conn.type), f"type {int(conn.type)}")
        ptr = int(self.obj("pointer", conn_addr + self.conn_obj_off))
        name = {"FSNOTIFY_OBJ_TYPE_INODE": "inode", "FSNOTIFY_OBJ_TYPE_VFSMOUNT": "mount",
                "FSNOTIFY_OBJ_TYPE_SB": "sb"}.get(kind)
        if not name or not ptr:
            return "detached" if kind == "FSNOTIFY_OBJ_TYPE_DETACHED" or not ptr else kind, ptr
        if name == "inode":
            off = self.vmlinux.get_type("inode").relative_child_offset("i_fsnotify_marks") if self.obj_is_connp else 0
        elif name == "mount":
            # 5.10/6.1: &mount->mnt_fsnotify_marks; 6.12: the vfsmount inside struct mount (real_mount())
            member = "mnt_fsnotify_marks" if self.obj_is_connp else "mnt"
            off = self.vmlinux.get_type("mount").relative_child_offset(member)
        else:
            off = self.vmlinux.get_type("super_block").relative_child_offset("s_fsnotify_marks") \
                if self.obj_is_connp else 0
        return name, ptr - off

    def mark(self, addr: int) -> Dict:
        """One fsnotify_mark: its group, masks, flags and the object it is attached to."""
        m = self.obj("fsnotify_mark", addr)
        out = {"addr": addr, "group": int(m.group), "mask": int(m.mask), "ignore_mask": int(m.ignore_mask),
               "flags": int(m.flags), "kind": "detached", "obj": 0}
        conn = int(m.connector)
        if conn:
            out["kind"], out["obj"] = self.connector_object(conn)
            out.update(self.object_info(out["kind"], out["obj"]))
        return out

    def object_info(self, kind: str, addr: int) -> Dict:
        if kind == "inode":
            inode = self.obj("inode", addr)
            sb = inode.i_sb.dereference()
            return {"ino": int(inode.i_ino), "sdev": int(sb.s_dev), "gen": int(inode.i_generation),
                    "export_op": self.sym_name(int(sb.s_export_op)), "path": self.inode_path(inode),
                    "fstype": self.fstype(sb)}
        if kind == "mount":
            mnt = self.obj("mount", addr)
            sb = mnt.mnt.mnt_sb.dereference()
            return {"mnt_id": int(mnt.mnt_id), "sdev": int(sb.s_dev), "path": self.mount_path(mnt),
                    "fstype": self.fstype(sb)}
        if kind == "sb":
            sb = self.obj("super_block", addr)
            mnts = self.sb_mounts(sb)
            return {"sdev": int(sb.s_dev), "fstype": self.fstype(sb),
                    "path": self.mount_path(self.obj("mount", mnts[0])) if mnts else ""}
        return {}

    def fstype(self, sb) -> str:
        try:
            return utility.pointer_to_string(sb.s_type.dereference().name, 64)
        except exceptions.InvalidAddressException:
            return "?"

    # ---- paths -----------------------------------------------------------------------------------------------
    def sb_mounts(self, sb) -> List[int]:
        off = self.vmlinux.get_type("mount").relative_child_offset("mnt_instance")
        head = sb.s_mounts.vol.offset
        return [a - off for a in L.walk_list(head, int(sb.s_mounts.next), lambda n: int(self.obj("list_head", n).next))]

    def mount_path(self, mnt) -> str:
        try:
            return linux.LinuxUtilities.do_get_path(self.root[0], self.root[1], mnt.get_dentry_current(),
                                                    mnt.get_vfsmnt_current()) or ""
        except exceptions.InvalidAddressException:
            return ""

    def inode_path(self, inode) -> str:
        """Path of an inode through its first dentry alias and the first mount of its superblock; '' if it has no
        dentry left (the kernel keeps marks on inodes, not on names)."""
        addr = inode.vol.offset
        if addr in self._paths:
            return self._paths[addr]
        path = ""
        try:
            first = int(anon(inode, "i_dentry").first)
            if first:
                dt = self.vmlinux.get_type("dentry")
                d_u = self.vmlinux.get_type(dt.vol.members["d_u"][1].vol.type_name.split(constants.BANG)[-1])
                d_alias = dt.relative_child_offset("d_u") + d_u.relative_child_offset("d_alias")
                mnts = self.sb_mounts(inode.i_sb.dereference())
                if mnts:
                    path = self.dentry_path(first - d_alias, mnts[0])
                    if int(inode.i_nlink) == 0:
                        path += " (deleted)"
        except (exceptions.InvalidAddressException, L.WalkError, AttributeError) as e:
            vollog.info(f"inode {addr:#x}: {e}")
        self._paths[addr] = path.strip()
        return self._paths[addr]

    def dentry_path(self, dentry: int, mount: int) -> str:
        """prepend_path() from addresses: names up to the mount root, then on through the parent mounts.
        (LinuxUtilities.do_get_path wants a dentry pointer object; an inode mark only gives an address.)"""
        parts: List[str] = []
        seen = set()
        mnt = self.obj("mount", mount)
        while dentry not in seen and len(seen) < 4096:
            seen.add(dentry)
            de = self.obj("dentry", dentry)
            parent = int(de.d_parent)
            if dentry == int(mnt.mnt.mnt_root) or dentry == parent:
                up = int(mnt.mnt_parent)
                if not up or up == mnt.vol.offset:
                    break  # the global root
                dentry, mnt = int(mnt.mnt_mountpoint), self.obj("mount", up)
                continue
            parts.append(de.d_name.name_as_str())
            dentry = parent
        return "/" + "/".join(reversed(parts))

    # ---- fdinfo ----------------------------------------------------------------------------------------------
    def fhandle(self, m: Dict) -> Optional[Tuple[int, bytes]]:
        try:
            return L.file_handle(m["export_op"], m["ino"], m["gen"], self.fid_api)
        except NotImplementedError:
            vollog.warning(f"file handle of {m['export_op']} not reproduced; fdinfo line printed without it")
            return None

    def inotify_lines(self, group) -> List[str]:
        out = []
        wd_off = self.vmlinux.get_type("inotify_inode_mark").relative_child_offset("wd")
        for addr in self.group_marks(group):
            m = self.mark(addr)
            if m["kind"] != "inode":
                continue
            wd = int(self.obj("int", addr + wd_off))
            out.append(L.inotify_fdinfo(wd, m["ino"], m["sdev"], m["mask"], m["flags"], self.fhandle(m)))
        return out

    def fanotify_lines(self, group) -> List[str]:
        data = anon(group, "fanotify_data")
        out = [L.fanotify_fdinfo_header(int(data.flags), int(data.f_flags))]
        for addr in self.group_marks(group):
            m = self.mark(addr)
            kind = {"inode": L.OBJ_INODE, "mount": L.OBJ_VFSMOUNT, "sb": L.OBJ_SB}.get(m["kind"])
            line = L.fanotify_fdinfo(kind, m["flags"], m["mask"], m["ignore_mask"], ino=m.get("ino", 0),
                                     sdev=m.get("sdev", 0), mnt_id=m.get("mnt_id", 0),
                                     fh=self.fhandle(m) if kind == L.OBJ_INODE else None)
            if line:
                out.append(line)
        return out

    def wd(self, mark_addr: int) -> int:
        return int(self.obj("int", mark_addr + self.vmlinux.get_type("inotify_inode_mark").relative_child_offset("wd")))

    # ---- queued events ---------------------------------------------------------------------------------------
    def event_list(self, head) -> List[int]:
        """fsnotify_event addresses (struct fsnotify_event is first in every event type) on a list."""
        return list(L.walk_list(head.vol.offset, int(head.next), lambda n: int(self.obj("list_head", n).next)))

    def inotify_events(self, group) -> List[Dict]:
        out = []
        for addr in self.event_list(group.notification_list):
            if addr == int(group.overflow_event or 0):
                out.append({"mask": 0x4000, "wd": -1, "cookie": 0, "name": ""})  # IN_Q_OVERFLOW
                continue
            e = self.obj("inotify_event_info", addr)
            n = int(e.name_len)
            name = self.layer.read(e.name.vol.offset, min(n, MAX_NAME)).split(b"\0")[0].decode("utf-8", "replace") \
                if n else ""
            out.append({"mask": int(e.mask), "wd": int(e.wd), "cookie": int(e.sync_cookie), "name": name})
        return out

    def pid_nr(self, pid_ptr: int) -> int:
        if not pid_ptr:
            return 0
        numbers = self.vmlinux.get_type("pid").relative_child_offset("numbers")  # upid numbers[] (flexible array)
        return int(self.obj("upid", pid_ptr + numbers).nr)

    def fanotify_event(self, addr: int, queue: str) -> Dict:
        e = self.obj("fanotify_event", addr)
        etype = self.event_types.get(int(anon(e, "type")), "?").replace("FANOTIFY_EVENT_TYPE_", "")
        out = {"queue": queue, "type": etype, "mask": int(e.mask), "pid": self.pid_nr(int(e.pid)), "path": "",
               "state": "", "response": "", "fd": ""}
        if etype in ("PATH", "PATH_PERM"):
            ev = self.obj("fanotify_perm_event" if etype == "PATH_PERM" else "fanotify_path_event", addr)
            p = ev.path
            try:
                vfsmnt = p.mnt.dereference()
                out["path"] = (linux.LinuxUtilities.do_get_path(self.root[0], self.root[1],
                                                                p.dentry, vfsmnt) or "").strip()
            except exceptions.InvalidAddressException:
                pass
            if etype == "PATH_PERM":
                out.update(state=int(ev.state), response=int(ev.response), fd=int(ev.fd))
        return out

    def fanotify_events(self, group) -> List[Dict]:
        out = [self.fanotify_event(a, "notification") for a in self.event_list(group.notification_list)
               if a != int(group.overflow_event or 0)]
        out += [self.fanotify_event(a, "access") for a in self.event_list(anon(group, "fanotify_data").access_list)]
        return out

    # ---- every superblock ------------------------------------------------------------------------------------
    def all_connectors(self) -> Iterator[Tuple[str, int, int]]:
        """(kind, object address, connector address) for every inode, superblock and mount with marks."""
        head = self.vmlinux.object_from_symbol("super_blocks")
        s_list = self.vmlinux.get_type("super_block").relative_child_offset("s_list")
        i_sb_list = self.vmlinux.get_type("inode").relative_child_offset("i_sb_list")
        i_marks = self.vmlinux.get_type("inode").relative_child_offset("i_fsnotify_marks")
        nxt = lambda n: int(self.obj("list_head", n).next)  # noqa: E731
        for sb_node in L.walk_list(head.vol.offset, int(head.next), nxt):
            sb = self.obj("super_block", sb_node - s_list)
            try:
                if sb.has_member("s_fsnotify_marks"):
                    conn = int(sb.s_fsnotify_marks)
                else:  # 6.12: struct fsnotify_sb_info *s_fsnotify_info
                    info = int(sb.s_fsnotify_info)
                    conn = int(self.obj("fsnotify_sb_info", info).sb_marks) if info else 0
                if conn:
                    yield "sb", sb.vol.offset, conn
                for m in self.sb_mounts(sb):
                    conn = int(self.obj("mount", m).mnt_fsnotify_marks)
                    if conn:
                        yield "mount", m, conn
                for node in L.walk_list(sb.s_inodes.vol.offset, int(sb.s_inodes.next), nxt):
                    conn = int(self.obj("pointer", node - i_sb_list + i_marks))
                    if conn:
                        yield "inode", node - i_sb_list, conn
            except (exceptions.InvalidAddressException, L.WalkError) as e:
                vollog.info(f"super_block {sb.vol.offset:#x}: {e}")

    def group_kind(self, group_addr: int) -> str:
        ops = int(self.obj("fsnotify_group", group_addr).ops)
        name = self.sym_name(ops)
        return {"inotify_fsnotify_ops": "inotify", "fanotify_fsnotify_ops": "fanotify"}.get(
            name, name.replace("_fsnotify_ops", "") or f"ops {ops:#x}")


def _requirements():
    return [
        requirements.ModuleRequirement(name="kernel", description="Linux kernel", architectures=["Intel64"]),
        requirements.VersionRequirement(name="pslist", component=pslist.PsList, version=(4, 0, 0)),
        requirements.VersionRequirement(name="linuxutils", component=linux.LinuxUtilities, version=(2, 0, 0)),
        requirements.ListRequirement(name="pid", element_type=int, optional=True,
                                     description="Only these process IDs"),
    ]


def _tasks(context, config):
    return pslist.PsList.list_tasks(context, config["kernel"], pslist.PsList.create_pid_filter(config.get("pid")))


class Inotify(interfaces.plugins.PluginInterface):
    """Every inotify watch held by every task: watch descriptor, inode, device, path and mask."""

    _required_framework_version = (2, 0, 0)
    _version = (1, 0, 0)

    @classmethod
    def get_requirements(cls):
        return _requirements() + [
            requirements.BooleanRequirement(name="fdinfo", default=False, optional=True,
                                            description="Print the inotify lines of /proc/<pid>/fdinfo/<fd>"),
            requirements.BooleanRequirement(name="events", default=False, optional=True,
                                            description="List the events queued and not read yet"),
        ]

    def _generator(self):
        r = Reader(self.context, self.config["kernel"])
        for task, fd, filp, kind in r.notify_fds(_tasks(self.context, self.config)):
            if kind != "inotify":
                continue
            base = (int(task.pid), utility.array_to_string(task.comm), fd)
            try:
                group = r.group_of(filp)
                if self.config.get("fdinfo"):
                    for line in r.inotify_lines(group):
                        yield 0, base + (line,)
                elif self.config.get("events"):
                    for e in r.inotify_events(group):
                        yield 0, base + (e["wd"], L.inotify_mask_names(e["mask"]), e["cookie"], e["name"])
                else:
                    for addr in r.group_marks(group):
                        m = r.mark(addr)
                        yield 0, base + (r.wd(addr), m.get("ino", 0), L.dev_text(m.get("sdev", 0)),
                                         m.get("path", ""), L.inotify_mask_names(L.inotify_user_mask(m["mask"], m["flags"])),
                                         int(group.q_len), m["kind"])
            except (exceptions.InvalidAddressException, L.WalkError) as e:
                vollog.info(f"pid {task.pid} fd {fd}: {e}", exc_info=True)

    def run(self):
        head = [("PID", int), ("Process", str), ("FD", int)]
        if self.config.get("fdinfo"):
            cols = head + [("Fdinfo", str)]
        elif self.config.get("events"):
            cols = head + [("WD", int), ("Mask", str), ("Cookie", int), ("Name", str)]
        else:
            cols = head + [("WD", int), ("Inode", int), ("Device", str), ("Path", str), ("Mask", str),
                           ("Queued", int), ("Object", str)]
        return renderers.TreeGrid(cols, self._generator())


class Fanotify(interfaces.plugins.PluginInterface):
    """Every fanotify group held by every task: class and flags, marks, and queued or pending permission events."""

    _required_framework_version = (2, 0, 0)
    _version = (1, 0, 0)

    @classmethod
    def get_requirements(cls):
        return _requirements() + [
            requirements.BooleanRequirement(name="fdinfo", default=False, optional=True,
                                            description="Print the fanotify lines of /proc/<pid>/fdinfo/<fd>"),
        ]

    def _generator(self):
        r = Reader(self.context, self.config["kernel"])
        for task, fd, filp, kind in r.notify_fds(_tasks(self.context, self.config)):
            if kind != "fanotify":
                continue
            base = (int(task.pid), utility.array_to_string(task.comm), fd)
            try:
                group = r.group_of(filp)
                if self.config.get("fdinfo"):
                    for line in r.fanotify_lines(group):
                        yield 0, base + (line,)
                    continue
                data = anon(group, "fanotify_data")
                gflags = int(data.flags)
                yield 0, base + ("group", L.fan_init_names(gflags), "", "", "",
                                 f"event-flags={L.open_flag_names(int(data.f_flags))} queued={int(group.q_len)}")
                for addr in r.group_marks(group):
                    m = r.mark(addr)
                    where = m.get("path", "")
                    ident = {"inode": f"ino={m.get('ino', 0)}", "mount": f"mnt_id={m.get('mnt_id', 0)}"}.get(
                        m["kind"], "")
                    yield 1, base + (f"{m['kind']} mark", L.fanotify_mask_names(m["mask"]),
                                     L.fanotify_mask_names(m["ignore_mask"]) if m["ignore_mask"] else "-",
                                     where, f"{ident} dev={L.dev_text(m.get('sdev', 0))} {m.get('fstype', '')}".strip(),
                                     f"mflags={L.names(L.fanotify_mark_user_flags(m['flags']), L.FAN_MARK_USER)}")
                for e in r.fanotify_events(group):
                    detail = f"pid={e['pid']}"
                    if e["type"] == "PATH_PERM":
                        detail += (f" state={L.PERM_STATES.get(e['state'], e['state'])}"
                                   f" response={L.FAN_RESPONSES.get(e['response'] & 3, e['response'])} fd={e['fd']}")
                    yield 1, base + (f"{e['queue']} event", L.fanotify_mask_names(e["mask"]), "-", e["path"],
                                     e["type"], detail)
            except (exceptions.InvalidAddressException, L.WalkError) as e:
                vollog.info(f"pid {task.pid} fd {fd}: {e}", exc_info=True)

    def run(self):
        head = [("PID", int), ("Process", str), ("FD", int)]
        if self.config.get("fdinfo"):
            return renderers.TreeGrid(head + [("Fdinfo", str)], self._generator())
        return renderers.TreeGrid(head + [("Kind", str), ("Mask", str), ("IgnoredMask", str), ("Path", str),
                                          ("Object", str), ("Detail", str)], self._generator())


class Marks(interfaces.plugins.PluginInterface):
    """Every fsnotify mark reached from the superblocks (inodes, mounts, filesystems), with the group that owns
    it and the tasks holding that group's fd. Finds groups no task holds an fd to."""

    _required_framework_version = (2, 0, 0)
    _version = (1, 0, 0)

    @classmethod
    def get_requirements(cls):
        return [r for r in _requirements() if r.name != "pid"]

    def _generator(self):
        r = Reader(self.context, self.config["kernel"])
        owners = r.owners(pslist.PsList.list_tasks(self.context, self.config["kernel"]))
        for kind, obj, conn in r.all_connectors():
            try:
                info = r.object_info(kind, obj)
                for addr in r.connector_marks(conn):
                    m = r.mark(addr)
                    gk = r.group_kind(m["group"])
                    mask = (L.inotify_mask_names(L.inotify_user_mask(m["mask"], m["flags"])) if gk == "inotify"
                            else L.fanotify_mask_names(m["mask"]))
                    yield 0, (kind, info.get("ino", info.get("mnt_id", 0)), L.dev_text(info.get("sdev", 0)),
                              info.get("fstype", ""), info.get("path", ""), gk, f"{m['group']:#x}",
                              r.wd(addr) if gk == "inotify" else renderers.NotApplicableValue(), mask,
                              L.fanotify_mask_names(m["ignore_mask"]) if m["ignore_mask"] else "-",
                              ",".join(owners.get(m["group"], [])) or "-")
            except (exceptions.InvalidAddressException, L.WalkError) as e:
                vollog.info(f"{kind} {obj:#x}: {e}")

    def run(self):
        return renderers.TreeGrid([("Object", str), ("Inode/MntID", int), ("Device", str), ("FsType", str),
                                   ("Path", str), ("Group", str), ("GroupAddr", str), ("WD", int), ("Mask", str),
                                   ("IgnoredMask", str), ("Holders", str)], self._generator())
