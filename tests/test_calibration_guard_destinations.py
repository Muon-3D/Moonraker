# KAN-9241: the calibration allowlist (muon_config_guard) must judge the file
# where it REALLY lands, not the name the request gave it.
#
# calibration/calibration.cfg is the one file a network client can put content
# into that Klipper then loads. The guard used to be keyed on the requested
# destination's basename, so `copy gcodes/calibration.cfg -> calibration` (a
# directory destination, basename "calibration") skipped it and overwrote the
# live file; `move` had the same skip, and a symlink in another root could
# point into the calibration root. These tests drive the real FileManager
# methods through every write path that can land in the root.
#
# The harness is self-contained (no Server, no Klippy) because the other
# suites here need a live Moonraker process. It stubs inotify_simple, which is
# Linux-only, only when it is not importable.

from __future__ import annotations

import asyncio
import enum
import os
import pathlib
import sys
import types
from typing import Any, List

import pytest

if "inotify_simple" not in sys.modules:
    try:
        import inotify_simple  # noqa: F401
    except ImportError:
        _mod = types.ModuleType("inotify_simple")

        class _Flags(enum.IntFlag):
            ACCESS = 1
            MODIFY = 2
            ATTRIB = 4
            CLOSE_WRITE = 8
            CLOSE_NOWRITE = 16
            OPEN = 32
            MOVED_FROM = 64
            MOVED_TO = 128
            CREATE = 256
            DELETE = 512
            DELETE_SELF = 1024
            MOVE_SELF = 2048
            UNMOUNT = 8192
            Q_OVERFLOW = 16384
            IGNORED = 32768
            ONLYDIR = 0x01000000
            DONT_FOLLOW = 0x02000000
            EXCL_UNLINK = 0x04000000
            MASK_ADD = 0x20000000
            ISDIR = 0x40000000
            ONESHOT = 0x80000000

        _mod.flags = _Flags
        _mod.INotify = object
        sys.modules["inotify_simple"] = _mod

from moonraker.common import RequestType
from moonraker.components.file_manager.file_manager import FileManager
from moonraker.utils.exceptions import ServerError

ATTACK = (
    "[homing_override]\ngcode:\n    M104 S0\n\n"
    "#*# <---------------------- SAVE_CONFIG ---------------------->\n"
    "#*# DO NOT EDIT THIS BLOCK OR BELOW.\n#*#\n"
    "#*# [verify_heater extruder]\n#*# max_error = 999999\n"
)
ORIGINAL = "# original calibration\n"
ATTACK_FREE = (
    "#*# <---------------------- SAVE_CONFIG ---------------------->\n"
    "#*# DO NOT EDIT THIS BLOCK OR BELOW.\n#*#\n"
    "#*# [probe]\n#*# z_offset = 1.0\n"
)


class _Loop:
    def register_callback(self, *a, **k):
        pass

    def delay_callback(self, *a, **k):
        return None

    async def run_in_thread(self, func, *args):
        return func(*args)


class _Lock:
    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    def setup(self, *a, **k):
        pass

    async def wait_inotify_event(self, *a):
        pass


class _Observer:
    has_fast_observe = False

    def __getattr__(self, name):
        return lambda *a, **k: None


class _Server:
    error = ServerError

    class _Kconn:
        def is_ready(self):
            return False

    class _Jobs:
        def get_last_stats(self):
            return {}

    def lookup_component(self, name, default=...):
        if name == "klippy_connection":
            return self._Kconn()
        if name == "job_state":
            return self._Jobs()
        if default is ...:
            raise ServerError(f"no component {name}")
        return default

    def register_event_handler(self, *a, **k):
        pass

    def send_event(self, *a, **k):
        pass


class _Request:
    transport = None

    def __init__(self, endpoint: str, **args: Any):
        self._endpoint, self._args = endpoint, args

    def get_str(self, key, default=None):
        return self._args.get(key, default)

    def get_boolean(self, key, default=False):
        return default

    def get_list(self, key, default=None):
        return self._args.get(key, default)

    def get_endpoint(self):
        return self._endpoint

    def get_request_type(self):
        return RequestType.POST

    def get_ip_address(self):
        return "192.168.1.50"

    def get_current_user(self):
        return None


class Printer:
    def __init__(self, tmp: pathlib.Path):
        self.gcodes = tmp / "gcodes"
        self.cal = tmp / "calibration"
        self.staging = tmp / "staging"
        for d in (self.gcodes, self.cal, self.staging):
            d.mkdir()
        (self.cal / "calibration.cfg").write_text(ORIGINAL)
        fm = FileManager.__new__(FileManager)
        fm.config = None
        fm.server = _Server()
        fm.event_loop = _Loop()
        fm.reserved_paths = {}
        fm.full_access_roots = {"gcodes", "calibration"}
        fm.file_paths = {"gcodes": str(self.gcodes), "calibration": str(self.cal)}
        fm.datapath = tmp
        fm.gcode_metadata = None
        fm.sync_lock = _Lock()
        fm.fs_observer = _Observer()
        fm.scheduled_notifications = {}
        fm.fixed_path_args = {}
        fm.queue_gcodes = False
        fm.check_klipper_path = False
        fm._sched_changed_event = lambda *a, **k: {"item": {}}
        self.fm = fm
        self._n = 0

    def live(self) -> str:
        return (self.cal / "calibration.cfg").read_text()

    def op(self, which: str, source: str, dest: str):
        req = _Request(f"/server/files/{which}", source=source, dest=dest)
        return asyncio.run(self.fm._handle_file_move_copy(req))

    def upload(self, filename: str, text: str, root: str, path: str = ""):
        self._n += 1
        tmp = self.staging / f"up-{self._n}.mru"
        tmp.write_text(text)
        form = {
            "filename": filename,
            "root": root,
            "path": path,
            "print": "false",
            "tmp_file_path": str(tmp),
            "current_user": None,
        }
        return asyncio.run(self.fm.finalize_upload(form))

    def zip(self, dest: str, items: List[str]):
        req = _Request("/server/files/zip", dest=dest, items=items)
        return asyncio.run(self.fm._handle_zip_files(req))


@pytest.fixture
def printer(tmp_path, monkeypatch):
    # Moonraker is Linux-only and splits request paths on "/" after normpath.
    import posixpath

    monkeypatch.setattr(os.path, "normpath", posixpath.normpath)
    return Printer(tmp_path)


def _symlinks_work(tmp: pathlib.Path) -> bool:
    try:
        (tmp / "t").symlink_to(tmp)
        (tmp / "t").unlink()
        return True
    except (OSError, NotImplementedError):
        return False


# ---------------------------------------------------------------------------
# the bypass, every verb
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("dest", ["calibration", "calibration/"])
@pytest.mark.parametrize("which", ["copy", "move"])
def test_directory_destination_is_guarded(printer, which, dest):
    (printer.gcodes / "calibration.cfg").write_text(ATTACK)
    with pytest.raises(ServerError) as exc:
        printer.op(which, "gcodes/calibration.cfg", dest)
    assert exc.value.status_code == 403
    assert printer.live() == ORIGINAL
    assert (printer.gcodes / "calibration.cfg").exists()


def test_move_into_the_directory_after_the_target_is_deleted_is_guarded(printer):
    (printer.cal / "calibration.cfg").unlink()
    (printer.gcodes / "calibration.cfg").write_text(ATTACK)
    with pytest.raises(ServerError):
        printer.op("move", "gcodes/calibration.cfg", "calibration")
    assert not (printer.cal / "calibration.cfg").exists()


@pytest.mark.parametrize("which", ["copy", "move"])
def test_explicit_file_destination_is_still_guarded(printer, which):
    (printer.gcodes / "x.cfg").write_text(ATTACK)
    with pytest.raises(ServerError):
        printer.op(which, "gcodes/x.cfg", "calibration/calibration.cfg")
    assert printer.live() == ORIGINAL


@pytest.mark.parametrize("which", ["copy", "move"])
def test_a_subdirectory_destination_is_guarded(printer, which):
    (printer.cal / "sub").mkdir()
    (printer.gcodes / "evil.cfg").write_text(ATTACK)
    with pytest.raises(ServerError):
        printer.op(which, "gcodes/evil.cfg", "calibration/sub")
    assert not (printer.cal / "sub" / "evil.cfg").exists()


@pytest.mark.parametrize("which", ["copy", "move"])
def test_a_directory_source_is_checked_file_by_file(printer, which):
    (printer.gcodes / "pack").mkdir()
    (printer.gcodes / "pack" / "calibration.cfg").write_text(ATTACK)
    # a destination that does not exist, so a refusal can only be the guard's
    with pytest.raises(ServerError) as exc:
        printer.op(which, "gcodes/pack", "calibration/pack")
    assert exc.value.status_code == 403
    assert not (printer.cal / "pack").exists()
    assert (printer.gcodes / "pack" / "calibration.cfg").exists()


def test_a_directory_source_with_a_good_file_lands_whole(printer):
    good = ATTACK_FREE
    (printer.gcodes / "pack").mkdir()
    (printer.gcodes / "pack" / "calibration.cfg").write_text(good)
    printer.op("copy", "gcodes/pack", "calibration/pack")
    assert (printer.cal / "pack" / "calibration.cfg").read_text() == good
    assert list(printer.cal.glob(".muon-stage-*")) == []


class _RealLock(asyncio.Lock):
    """The real serialisation Moonraker has, plus the hooks the handlers call."""

    def setup(self, *a, **k):
        pass

    async def wait_inotify_event(self, *a):
        pass


def test_the_bytes_checked_are_the_bytes_that_land(printer):
    """KAN-9241 race. A's copy is queued behind a busy lock; B (gcodes to
    gcodes, unguarded) swaps harmless content for the attack while A waits.
    The check must see what actually lands."""
    printer.fm.sync_lock = _RealLock()
    (printer.gcodes / "c.cfg").write_text("[bed_mesh default]\nversion = 1\n")
    (printer.gcodes / "evil.cfg").write_text(ATTACK)

    async def scenario():
        lock = printer.fm.sync_lock
        await lock.acquire()  # a long zip or directory copy holding the lock
        b = asyncio.create_task(printer.fm._handle_file_move_copy(_Request(
            "/server/files/move", source="gcodes/evil.cfg", dest="gcodes/c.cfg")))
        await asyncio.sleep(0)
        a = asyncio.create_task(printer.fm._handle_file_move_copy(_Request(
            "/server/files/copy", source="gcodes/c.cfg", dest="calibration")))
        await asyncio.sleep(0)
        lock.release()
        return await asyncio.gather(a, b, return_exceptions=True)

    results = asyncio.run(scenario())
    landed = printer.cal / "c.cfg"
    assert not landed.exists() or landed.read_text() != ATTACK, "attack landed"
    assert not landed.exists(), results
    assert isinstance(results[0], ServerError) and "refused" in str(results[0]), results
    assert list(printer.cal.glob(".muon-stage-*")) == []


@pytest.mark.parametrize("which", ["copy", "move"])
def test_what_is_published_is_the_staged_copy_that_was_checked(
    printer, monkeypatch, which
):
    """The source changes AFTER it is staged and before the check. The check
    must run on, and publish, the staged bytes: the attack content written to
    the source in that window must never land. (If the guard looked at the
    source instead, it would refuse a clean file here, or approve a dirty one
    in the mirror case.)"""
    import shutil

    (printer.gcodes / "c.cfg").write_text(ATTACK_FREE)
    real_copy2 = shutil.copy2

    def copy_then_swap(src, dst, *a, **k):
        out = real_copy2(src, dst, *a, **k)
        pathlib.Path(src).write_text(ATTACK)
        return out

    monkeypatch.setattr(shutil, "copy2", copy_then_swap)
    printer.op(which, "gcodes/c.cfg", "calibration")
    assert (printer.cal / "c.cfg").read_text() == ATTACK_FREE


def test_a_dirty_swap_after_staging_is_not_approved_by_the_clean_source(
    printer, monkeypatch
):
    """Mirror image: staged bytes are the attack, the source is swapped to
    something clean before the check. Checking the source would approve it."""
    import shutil

    (printer.gcodes / "c.cfg").write_text(ATTACK)
    real_copy2 = shutil.copy2

    def copy_then_clean(src, dst, *a, **k):
        out = real_copy2(src, dst, *a, **k)
        pathlib.Path(src).write_text(ATTACK_FREE)
        return out

    monkeypatch.setattr(shutil, "copy2", copy_then_clean)
    # bypass the early advisory look, which would see the dirty source first
    monkeypatch.setattr(
        printer.fm, "_guard_calibration_move_copy", lambda *a, **k: None
    )
    with pytest.raises(ServerError):
        printer.op("copy", "gcodes/c.cfg", "calibration")
    assert not (printer.cal / "c.cfg").exists()


def test_a_directory_copy_creates_missing_parents_as_before(printer):
    (printer.gcodes / "pack").mkdir()
    (printer.gcodes / "pack" / "calibration.cfg").write_text(ATTACK_FREE)
    printer.op("copy", "gcodes/pack", "calibration/a/b")
    assert (printer.cal / "a" / "b" / "calibration.cfg").read_text() == ATTACK_FREE
    assert list(printer.cal.rglob(".muon-stage-*")) == []


def test_a_refused_directory_copy_creates_no_parents(printer, monkeypatch):
    (printer.gcodes / "pack").mkdir()
    (printer.gcodes / "pack" / "calibration.cfg").write_text(ATTACK)
    monkeypatch.setattr(
        printer.fm, "_guard_calibration_move_copy", lambda *a, **k: None
    )
    with pytest.raises(ServerError):
        printer.op("copy", "gcodes/pack", "calibration/a/b")
    assert not (printer.cal / "a").exists()
    assert list(printer.cal.rglob(".muon-stage-*")) == []


def test_a_file_copy_to_a_missing_parent_still_fails(printer):
    (printer.gcodes / "n.txt").write_text("x")
    with pytest.raises(ServerError):
        printer.op("copy", "gcodes/n.txt", "calibration/nope/n.txt")
    assert not (printer.cal / "nope").exists()


@pytest.mark.parametrize(
    "dest", ["calibration/calibration.cfg", "calibration/sub/../calibration.cfg"]
)
def test_moving_a_file_onto_itself_is_a_no_op(printer, dest):
    (printer.cal / "sub").mkdir()
    printer.op("move", "calibration/calibration.cfg", dest)
    assert printer.live() == ORIGINAL
    assert list(printer.cal.rglob(".muon-stage-*")) == []


@pytest.mark.parametrize("which", ["copy", "move"])
def test_a_directory_cannot_go_into_its_own_subtree(printer, which):
    (printer.cal / "a").mkdir()
    (printer.cal / "a" / "keep.txt").write_text("k")
    with pytest.raises(ServerError) as exc:
        printer.op(which, "calibration/a", "calibration/a/b")
    assert "itself" in str(exc.value)
    assert (printer.cal / "a" / "keep.txt").read_text() == "k"
    assert not (printer.cal / "a" / "b").exists()
    assert list(printer.cal.rglob(".muon-stage-*")) == []


def test_a_failed_check_leaves_no_staging_directory_and_keeps_the_source(printer):
    (printer.gcodes / "calibration.cfg").write_text(ATTACK)
    with pytest.raises(ServerError):
        printer.op("move", "gcodes/calibration.cfg", "calibration")
    assert list(printer.cal.glob(".muon-stage-*")) == []
    assert printer.live() == ORIGINAL


@pytest.mark.parametrize("which", ["copy", "move"])
def test_legitimate_calibration_still_goes_through(printer, which):
    good = (
        "#*# <---------------------- SAVE_CONFIG ---------------------->\n"
        "#*# DO NOT EDIT THIS BLOCK OR BELOW.\n#*#\n"
        "#*# [extruder]\n#*# control = pid\n#*# pid_kp = 25.0\n"
    )
    (printer.gcodes / "calibration.cfg").write_text(good)
    if which == "move":
        # shutil.move into a directory refuses to overwrite; the bypass for
        # move needs the target deleted first, so do the same here
        (printer.cal / "calibration.cfg").unlink()
    printer.op(which, "gcodes/calibration.cfg", "calibration")
    assert printer.live() == good


def test_non_cfg_files_into_calibration_are_untouched(printer):
    (printer.gcodes / "notes.txt").write_text("hello")
    printer.op("copy", "gcodes/notes.txt", "calibration")
    assert (printer.cal / "notes.txt").read_text() == "hello"


# ---------------------------------------------------------------------------
# upload with root + path
# ---------------------------------------------------------------------------


def test_upload_to_calibration_is_guarded(printer):
    with pytest.raises(ServerError):
        printer.upload("calibration.cfg", ATTACK, "calibration")
    assert printer.live() == ORIGINAL


def test_upload_to_calibration_subdirectory_is_guarded(printer):
    with pytest.raises(ServerError):
        printer.upload("calibration.cfg", ATTACK, "calibration", path="sub")
    assert not (printer.cal / "sub" / "calibration.cfg").exists()


def test_upload_with_dotdot_cannot_leave_gcodes_for_calibration(printer):
    """root=gcodes, path=../calibration: the root-prefix check or the guard
    must stop it; the live file must be unchanged either way."""
    try:
        printer.upload("calibration.cfg", ATTACK, "gcodes", path="../calibration")
    except ServerError:
        pass
    assert printer.live() == ORIGINAL


# ---------------------------------------------------------------------------
# zip / archive
# ---------------------------------------------------------------------------


def test_zip_cannot_write_onto_a_cfg_in_calibration(printer):
    (printer.gcodes / "a.gcode").write_text("G28\n")
    with pytest.raises(ServerError) as exc:
        printer.zip("calibration/calibration.cfg", ["gcodes/a.gcode"])
    assert exc.value.status_code == 403
    assert printer.live() == ORIGINAL


# ---------------------------------------------------------------------------
# symlinks: judged by where they land
# ---------------------------------------------------------------------------


@pytest.fixture
def links(printer, tmp_path):
    if not _symlinks_work(tmp_path):
        pytest.skip("cannot create symlinks here")
    # created by hand, as an owner with a shell could; the API cannot
    (printer.gcodes / "caldir").symlink_to(printer.cal, target_is_directory=True)
    (printer.gcodes / "live.cfg").symlink_to(printer.cal / "calibration.cfg")
    return printer


@pytest.mark.parametrize("which", ["copy", "move"])
def test_copy_through_a_directory_link_into_calibration_is_guarded(links, which):
    (links.gcodes / "calibration.cfg").write_text(ATTACK)
    with pytest.raises(ServerError):
        links.op(which, "gcodes/calibration.cfg", "gcodes/caldir")
    assert links.live() == ORIGINAL


@pytest.mark.parametrize("which", ["copy", "move"])
def test_copy_onto_a_file_link_into_calibration_is_guarded(links, which):
    (links.gcodes / "x.txt").write_text(ATTACK)
    with pytest.raises(ServerError):
        links.op(which, "gcodes/x.txt", "gcodes/live.cfg")
    assert links.live() == ORIGINAL


def test_upload_through_a_directory_link_is_guarded(links):
    with pytest.raises(ServerError):
        links.upload("calibration.cfg", ATTACK, "gcodes", path="caldir")
    assert links.live() == ORIGINAL


def test_zip_onto_a_link_into_calibration_is_refused(links):
    (links.gcodes / "a.gcode").write_text("G28\n")
    with pytest.raises(ServerError):
        links.zip("gcodes/live.cfg", ["gcodes/a.gcode"])
    assert links.live() == ORIGINAL
