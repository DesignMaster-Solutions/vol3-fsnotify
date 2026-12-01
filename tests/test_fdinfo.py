"""--fdinfo against /proc/<pid>/fdinfo/<fd> as the live guest printed it before the dump, line by line."""
import pytest

from conftest import fdinfo_truth, needs_sample, vol

pytestmark = needs_sample


def by_fd(rows):
    out = {}
    for r in rows:
        out.setdefault((r["PID"], r["FD"]), []).append(r["Fdinfo"])
    return out


@pytest.fixture(scope="module")
def got():
    return {**by_fd(vol("linux.fsnotify.Inotify", "--fdinfo")), **by_fd(vol("linux.fsnotify.Fanotify", "--fdinfo"))}


def test_every_fd_the_guest_listed_and_no_other(got):
    want = fdinfo_truth()
    assert len(want) == 5
    assert set(got) == set(want)


def test_every_line_in_kernel_order(got):
    """The kernel ends inotify and inode fanotify lines with a space (before the file handle, or alone when the
    filesystem has none); the console keeps it, so this is an exact comparison."""
    want = fdinfo_truth()
    n = 0
    for key, lines in sorted(want.items()):
        assert got[key] == lines, key
        n += len(lines)
    assert n >= 45


def test_fanotify_header_and_every_mark_type(got):
    lines = [x for v in got.values() for x in v]
    assert sum(x.startswith("fanotify flags:") for x in lines) == 2
    assert any(x.startswith("fanotify mnt_id:") for x in lines)
    assert any(x.startswith("fanotify sdev:") for x in lines)
    assert any("ignored_mask:20 " in x and "mflags:40" in x for x in lines)
