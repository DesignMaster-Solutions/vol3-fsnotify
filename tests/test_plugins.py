"""The table modes of the three plugins against what the guest did and printed before the dump."""
import re

import pytest

from conftest import fdinfo_truth, kv, needs_sample, truth_lines, vol

pytestmark = needs_sample

IN_ONLYDIR, IN_MASK_ADD = 0x01000000, 0x20000000


@pytest.fixture(scope="module")
def inotify():
    return vol("linux.fsnotify.Inotify")


@pytest.fixture(scope="module")
def fanotify():
    return vol("linux.fsnotify.Fanotify")


@pytest.fixture(scope="module")
def marks():
    return vol("linux.fsnotify.Marks")


def tagged(tag):
    return [kv(x) for x in truth_lines() if x.startswith(tag + " ")]


def stat():
    """{path: (ino, user-space dev)} for every path the guest stat'ed."""
    return {d["path"]: (int(d["ino"]), d["dev"]) for d in tagged("stat") + tagged("etcdir")}


def inotify_watches():
    """{(pid, wd): (path, user mask)}: the last inotify_add_watch() per wd, IN_MASK_ADD merged, minus removed and
    deleted watches. The user mask is what fdinfo shows: IN_ONLYDIR and IN_MASK_ADD are not kept by the kernel."""
    out = {}
    for w in tagged("watch"):
        key, mask = (int(w["pid"]), int(w["wd"])), int(w["mask"], 16)
        old = out.get(key, (None, 0))[1] if mask & IN_MASK_ADD else 0
        out[key] = (w["path"], (old | mask) & ~(IN_ONLYDIR | IN_MASK_ADD))
    pid = {w["role"]: int(w["pid"]) for w in tagged("watch")}
    for t in tagged("rmwatch") + tagged("unlinked"):
        del out[(pid[t["role"]], int(t["wd"]))]
    return out


def mask_value(names, table):
    return sum(bit for bit, n in table.items() if n in names.split("|"))


def test_every_watch_of_the_demo_with_its_path_inode_and_mask(inotify):
    import fsnotify_lib as L
    want = inotify_watches()
    inflight = int(tagged("inflight")[0]["pid"])
    got = {(r["PID"], r["WD"]): r for r in inotify}
    st = stat()
    checked = 0
    for (pid, wd), (path, mask) in want.items():
        if pid == inflight:
            assert (pid, wd) not in got  # its fd was closed after sendmsg: no task holds it
            continue
        r = got[(pid, wd)]
        assert (r["Path"], r["Inode"]) == (path, st[path][0]), (pid, wd)
        assert mask_value(r["Mask"], L.IN_FLAGS) == mask, (pid, wd, r["Mask"])
        checked += 1
    assert checked == 7


def test_removed_and_deleted_watches_are_gone(inotify):
    files = int(tagged("watch")[0]["pid"])
    wds = {r["WD"] for r in inotify if r["PID"] == files}
    gone = {int(t["wd"]) for t in tagged("rmwatch") + tagged("unlinked")}
    assert len(gone) == 2 and not wds & gone and len(wds) == 5


def test_inotifywait_watches_every_directory_of_etc(inotify):
    rows = [r for r in inotify if r["Process"] == "inotifywait"]
    dirs = {d["path"]: int(d["ino"]) for d in tagged("etcdir")}
    assert len(dirs) > 20
    assert {r["Path"]: r["Inode"] for r in rows} == dirs
    assert sorted(r["WD"] for r in rows) == list(range(1, len(dirs) + 1))


def test_inotify_rows_agree_with_fdinfo(inotify):
    """Each table row carries the same wd/ino/sdev/mask as its fdinfo line (the fdinfo test pins those)."""
    want = fdinfo_truth()
    for r in inotify:
        line = next(x for x in want[(r["PID"], r["FD"])] if x.startswith(f"inotify wd:{r['WD']:x} "))
        f = dict(re.findall(r"(\w+):([0-9a-f]+)", line))
        assert int(f["ino"], 16) == r["Inode"]
        major, minor = map(int, r["Device"].split(":"))
        assert int(f["sdev"], 16) == major << 20 | minor


def test_queued_inotify_events_in_order():
    files = tagged("watch")[0]
    rows = vol("linux.fsnotify.Inotify", "--events", "--pid", files["pid"])
    wd = {w["path"]: int(w["wd"]) for w in tagged("watch") if w["role"] == "fsn-files"}
    removed, doomed = int(tagged("rmwatch")[0]["wd"]), int(tagged("unlinked")[0]["wd"])
    got = [(r["WD"], r["Mask"], r["Name"]) for r in rows]
    cookie = {r["Cookie"] for r in rows if r["Mask"] in ("IN_MOVED_FROM", "IN_MOVED_TO")}
    d, notes = wd["/srv/watched"], wd["/srv/watched/notes"]
    assert got == [(removed, "IN_IGNORED", ""),
                   (doomed, "IN_ATTRIB", ""), (doomed, "IN_DELETE_SELF", ""), (doomed, "IN_IGNORED", ""),
                   (d, "IN_CREATE", "new-report.txt"), (d, "IN_MOVED_FROM", "new-report.txt"),
                   (d, "IN_MOVED_TO", "final-report.txt"), (d, "IN_DELETE", "final-report.txt"),
                   (notes, "IN_MODIFY", "")]
    assert len(cookie) == 1 and cookie != {0}
    second = next(w["pid"] for w in tagged("watch") if w["role"] == "fsn-second")
    assert vol("linux.fsnotify.Inotify", "--events", "--pid", second) == []


def test_queue_length_column(inotify):
    q = {r["Process"]: r["Queued"] for r in inotify}
    assert q["fsn-files"] == 9 and q["fsn-second"] == 0


def fan_rows(rows, role):
    pid = int(next(g for g in tagged("fangroup") if g["role"] == role)["pid"])
    return [r for r in rows if r["PID"] == pid]


def flat(rows):
    out = []
    for r in rows:
        out.append(r)
        out += flat(r.get("__children", []))
    return out


@pytest.mark.parametrize("role,cls", [("fsn-fanotify", "FAN_CLASS_NOTIF"), ("fsn-guard", "FAN_CLASS_CONTENT")])
def test_fanotify_group_class(fanotify, role, cls):
    group = [r for r in flat(fan_rows(fanotify, role)) if r["Kind"] == "group"]
    assert len(group) == 1 and group[0]["Mask"].split("|")[0] == cls


def test_fanotify_marks_match_fanotify_mark_calls(fanotify):
    import fsnotify_lib as L
    rows = [r for r in flat(fanotify) if r["Kind"].endswith(" mark")]
    want = []
    for m in tagged("fanmark"):
        flags, mask = int(m["flags"], 16), int(m["mask"], 16)
        kind = "mount" if flags & 0x10 else "sb" if flags & 0x100 else "inode"
        ignored = bool(flags & 0x20)
        want.append((int(m["pid"]), f"{kind} mark", 0 if ignored else mask, mask if ignored else 0, m["path"]))
    got = [(r["PID"], r["Kind"], mask_value(r["Mask"], L.FAN_EVENTS), mask_value(r["IgnoredMask"], L.FAN_EVENTS),
            r["Path"]) for r in rows]
    assert sorted(got) == sorted(want) and len(want) == 5


def test_pending_permission_events(fanotify):
    rows = [r for r in flat(fan_rows(fanotify, "fsn-guard")) if r["Kind"].endswith(" event")]
    opening = {int(o["pid"]): o["path"] for o in tagged("opening")}
    held = next(e for e in tagged("permevent") if e["answer"] == "held")
    answered = {int(e["pid"]) for e in tagged("permevent")}
    waiting = [p for p in opening if p not in answered]
    assert len(waiting) == 1
    access = [r for r in rows if r["Kind"] == "access event"]
    queued = [r for r in rows if r["Kind"] == "notification event"]
    assert [(r["Path"], r["Mask"], r["Object"]) for r in access] == [(held["path"], "FAN_OPEN_PERM", "PATH_PERM")]
    assert kv(access[0]["Detail"]) == {"pid": held["pid"], "state": "reported", "response": "none",
                                       "fd": held["event_fd"]}
    assert [(r["Path"], kv(r["Detail"])["pid"], kv(r["Detail"])["state"]) for r in queued] == [
        (opening[waiting[0]], str(waiting[0]), "init")]
    states = {m.group(1): m.group(2) for x in truth_lines() for m in [re.match(r"state pid=(\d+) State: (\w)", x)] if m}
    assert states[held["pid"]] == "D" and states[str(waiting[0])] == "D"


def test_notification_events_with_the_process_that_caused_them(fanotify):
    rows = [r for r in flat(fan_rows(fanotify, "fsn-fanotify")) if r["Kind"] == "notification event"]
    me = next(g for g in tagged("fangroup") if g["role"] == "fsn-fanotify")["pid"]
    first_opener = next(e for e in tagged("permevent") if e["answer"] == "allow")["pid"]
    assert [(r["Path"], kv(r["Detail"])["pid"]) for r in rows] == [
        ("/mnt/data/app.log", me), ("/mnt/data/quiet.log", me), ("/mnt/data/guarded", first_opener)]
    # quiet.log has FAN_OPEN in the ignore mask of an inode mark: its open is not reported
    assert "FAN_OPEN" not in rows[1]["Mask"].split("|") and "FAN_OPEN" in rows[0]["Mask"].split("|")


def test_marks_sees_every_mark_and_who_holds_it(marks, inotify, fanotify):
    holders = {}
    for r in inotify:
        holders.setdefault(f"{r['PID']}:{r['FD']}", 0)
        holders[f"{r['PID']}:{r['FD']}"] += 1
    for r in flat(fanotify):
        if r["Kind"].endswith(" mark"):
            holders[f"{r['PID']}:{r['FD']}"] = holders.get(f"{r['PID']}:{r['FD']}", 0) + 1
    got = {}
    for r in marks:
        got[r["Holders"]] = got.get(r["Holders"], 0) + 1
    assert got == {**holders, "-": 1}


def test_marks_finds_the_group_no_task_holds(marks):
    path = "/srv/inflight"
    rows = [r for r in marks if r["Holders"] == "-"]
    assert [(r["Object"], r["Path"], r["Inode/MntID"], r["Group"]) for r in rows] == [
        ("inode", path, stat()[path][0], "inotify")]
    w = next(w for w in tagged("watch") if w["role"] == "fsn-inflight")
    assert rows[0]["WD"] == int(w["wd"])


def test_mount_and_sb_marks_in_marks(marks):
    mnt = next(x for x in truth_lines() if x.startswith("mountinfo ") and " /mnt/data " in x).split()
    rows = {r["Object"]: r for r in marks if r["Object"] in ("mount", "sb")}
    assert rows["mount"]["Inode/MntID"] == int(mnt[1]) and rows["mount"]["Path"] == "/mnt/data"
    assert rows["sb"]["Device"] == rows["mount"]["Device"] == mnt[3] and rows["sb"]["FsType"] == "tmpfs"
    quiet = [r for r in marks if r["Path"] == "/mnt/data/quiet.log"]
    assert [(r["Mask"], r["IgnoredMask"]) for r in quiet] == [("-", "FAN_OPEN")]
