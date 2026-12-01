import json
import os
import re
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "plugins", "linux"))

KVER = os.environ.get("KVER", "6.1.0-54-cloud-amd64")
SERIAL = os.path.join(ROOT, "sample", "expected", f"serial-{KVER}.log")
WORK = os.environ.get("FSNOTIFY_WORK", os.path.join(ROOT, "sample", "work"))
ELF = os.path.join(WORK, f"fsnotify-{KVER}.elf")
VOL = os.path.join(ROOT, ".venv", "bin", "vol")
PLUGINS = os.environ.get("FSNOTIFY_PLUGINS", os.path.join(ROOT, "plugins"))  # tests/sabotage.py points it elsewhere
needs_sample = pytest.mark.skipif(not os.path.exists(ELF), reason="memory sample not built/downloaded")


def truth_lines():
    """TRUTH lines the guest printed before the dump, without the prefix and the console's \\r."""
    return [x.rstrip("\r\n")[6:] for x in open(SERIAL, encoding="utf-8", errors="replace") if x.startswith("TRUTH ")]


def kv(line):
    return dict(re.findall(r"(\w+)=(\S+)", line))


def fdinfo_truth():
    """{(pid, fd): [inotify/fanotify lines of /proc/<pid>/fdinfo/<fd>, in kernel order]} as the guest printed them."""
    out = {}
    for x in truth_lines():
        m = re.match(r"fdinfo pid=(\d+) fd=(\d+) ((?:inotify|fanotify) .*)$", x)
        if m:
            out.setdefault((int(m.group(1)), int(m.group(2))), []).append(m.group(3))
    return out


def vol(plugin, *args):
    out = subprocess.run([VOL, "-q", "-r", "json", "-p", PLUGINS, "-s", os.path.join(WORK, "isf"), "-f", ELF,
                          plugin, *args], capture_output=True, text=True, check=True).stdout
    return json.loads(out[out.index("["):])
