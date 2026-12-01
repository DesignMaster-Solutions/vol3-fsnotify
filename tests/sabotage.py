"""Breaks the plugins on purpose, one defect at a time, and checks that the memory tests notice each one.
A sabotage that leaves every test green is a hole in the tests, unless every plugin prints exactly what it printed
before on this sample (an "equivalent" sabotage: the broken branch is not taken on this kernel).
Needs the memory sample (see sample/README.md). Usage: .venv/bin/python tests/sabotage.py [name filter]
Run it per kernel with KVER/FSNOTIFY_WORK as for pytest."""
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
P = "linux/fsnotify.py"
LIB = "linux/fsnotify_lib.py"
SABOTAGES = [
    ("connector obj taken as the object on every kernel", P,
     "self.obj_is_connp = not str(", "self.obj_is_connp = False and not str("),
    ("connector obj taken as fsnotify_connp_t on every kernel", P,
     "self.obj_is_connp = not str(", "self.obj_is_connp = True or not str("),
    ("file handle API by the wrong kernel version", P, "self.version >= (6, 5)", "self.version >= (6, 13)"),
    ("IN_ONESHOT not shown", LIB, "        out |= IN_ONESHOT\n", "        pass\n"),
    ("IN_EXCL_UNLINK not shown", LIB, "        out |= IN_EXCL_UNLINK\n", "        pass\n"),
    ("FAN_MARK_IGNORED_SURV_MODIFY not shown", LIB, "        out |= FAN_MARK_IGNORED_SURV_MODIFY\n", "        pass\n"),
    ("shmem handle with ino halves swapped", LIB, "ino & 0xffffffff, (ino >> 32) & 0xffffffff)",
     "(ino >> 32) & 0xffffffff, ino & 0xffffffff)"),
    ("i_generation not read", P, '"gen": int(inode.i_generation),', '"gen": 0,'),
    ("device from the inode instead of its superblock", P, '"sdev": int(sb.s_dev), "gen"', '"sdev": 0, "gen"'),
    ("wd read 4 bytes off", P, 'wd_off = self.vmlinux.get_type("inotify_inode_mark").relative_child_offset("wd")',
     'wd_off = self.vmlinux.get_type("inotify_inode_mark").relative_child_offset("wd") + 4'),
    ("group mark list misses its last mark", LIB, "    while node and node != head:\n",
     "    while node and node != head and len(seen) < 4:\n"),
    ("ignore mask read from the mask", P, '"ignore_mask": int(m.ignore_mask)', '"ignore_mask": int(m.mask)'),
    ("path stops at the mount root", P, "                if not up or up == mnt.vol.offset:\n",
     "                if True:\n"),
    ("event names cut at 4 bytes", P, "min(n, MAX_NAME)", "min(n, 4)"),
    ("event pid read from upid.ns", P, 'relative_child_offset("numbers")  # upid',
     'relative_child_offset("numbers") + 8  # upid'),
    ("access list (read, unanswered permission events) skipped", P,
     'self.event_list(anon(group, "fanotify_data").access_list)]', '[]]'),
    ("mount marks not looked for", P, "                for m in self.sb_mounts(sb):\n",
     "                for m in []:\n"),
    ("inode marks not looked for", P, "for node in L.walk_list(sb.s_inodes.vol.offset, int(sb.s_inodes.next), nxt):",
     "for node in []:"),
    ("device major/minor split at 8 bits", LIB, 'return f"{kdev >> 20}:{kdev & 0xfffff}"',
     'return f"{kdev >> 8}:{kdev & 0xff}"'),
]


def outputs(plugins):
    """Text output of every plugin mode on the sample, the way the tests run them."""
    sys.path.insert(0, os.path.join(ROOT, "tests"))
    from conftest import ELF, WORK
    runs = [["linux.fsnotify.Inotify"], ["linux.fsnotify.Inotify", "--fdinfo"], ["linux.fsnotify.Inotify", "--events"],
            ["linux.fsnotify.Fanotify"], ["linux.fsnotify.Fanotify", "--fdinfo"], ["linux.fsnotify.Marks"]]
    return [subprocess.run([os.path.join(ROOT, ".venv", "bin", "vol"), "-q", "-r", "json", "-p", plugins, "-s",
                            os.path.join(WORK, "isf"), "-f", ELF, *p], capture_output=True, text=True).stdout
            for p in runs]


if __name__ == "__main__":
    holes = equivalent = 0
    only = sys.argv[1] if len(sys.argv) > 1 else ""
    for name, f, old, new in SABOTAGES:
        if only not in name:
            continue
        d = tempfile.mkdtemp()
        shutil.copytree(os.path.join(ROOT, "plugins"), os.path.join(d, "plugins"))
        path = os.path.join(d, "plugins", f)
        src = open(path).read()
        assert src.count(old) == 1, f"anchor not unique/found: {name}"
        open(path, "w").write(src.replace(old, new))
        r = subprocess.run([sys.executable, "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider",
                            os.path.join(ROOT, "tests", "test_fdinfo.py"), os.path.join(ROOT, "tests", "test_plugins.py")],
                           env={**os.environ, "FSNOTIFY_PLUGINS": os.path.join(d, "plugins")},
                           capture_output=True, text=True)
        caught = r.returncode != 0
        same = not caught and outputs(os.path.join(d, "plugins")) == outputs(os.path.join(ROOT, "plugins"))
        equivalent += same
        holes += not caught and not same
        last = [x for x in r.stdout.splitlines() if x.startswith("FAILED")][:1]
        verdict = "CAUGHT" if caught else "SAME  " if same else "MISSED"
        print(f"{verdict}  {name}  {last[0][7:100] if last else ''}", flush=True)
        shutil.rmtree(d)
    ran = sum(only in s[0] for s in SABOTAGES)
    print(f"{ran - holes - equivalent}/{ran - equivalent} sabotages caught"
          + (f", {equivalent} equivalent on this sample (same output of every plugin mode)" if equivalent else ""))
    sys.exit(1 if holes else 0)
