# KAN-9561: the calibration folder is editable without developer mode.
#
# Two layers can refuse a calibration save with a 403, and both are covered:
#   1. muon_access_policy.classify/decide_action, by the caller's level and
#      home network (the `config` row was ADMIN + home_only for any non-gcodes
#      root, calibration included);
#   2. muon_config_guard.violations, by what the file contains.
# Neither looks at developer mode. The `config` and `defaults` roots stay
# behind the `config` row.

from __future__ import annotations

import pathlib

import pytest

from moonraker import muon_access_policy as policy
from moonraker import muon_config_guard as guard
from moonraker.common import RequestType

SHIPPED = (
    pathlib.Path(__file__).resolve().parents[2]
    / "Muon3D_Klipper" / "core" / "M1" / "calibration.cfg"
)
# The shipped template, as of Muon3D_Klipper core/M1/calibration.cfg
SHIPPED_TEXT = """\
# CALIBRATION CONFIG (writable layer)
# ANYTHING ABOVE THIS LINE IS IGNORED

#*# <---------------------- SAVE_CONFIG ---------------------->
#*# DO NOT EDIT THIS BLOCK OR BELOW. The contents are auto-generated.
#*#
#*# [bed_mesh default]
#*# version = 1
#*# points =
#*# \t  -0.040104, -0.123698, -0.207161, -0.239063
#*# \t  0.186589, 0.125130, 0.038021, 0.001823
#*# x_count = 4
#*# algo = bicubic
#*#
#*# [load_cell_probe]
#*# calibration_gain = 16
#*# reference_max_load_counts = -415828
#*# z_offset = 0.0
#*# trigger_counts = 30000
#*# mesh_trigger_counts = 50000
#*# mesh_settle = 0.05
#*#
#*# [extruder]
#*# control = pid
#*# pid_kp = 17.485
#*#
#*# [heater_bed]
#*# control = mpc
#*# fan_ambient_transfer = 1.19495, 1.5, 1.82628
#*#
#*# [input_shaper]
#*# shaper_type_x = mzv
#*# shaper_freq_x = 58.8
"""


def _auto(body: str) -> str:
    return "".join(f"#*# {ln}\n" for ln in body.splitlines())


class TestAccepted:
    def test_the_shipped_template_is_accepted_as_is(self):
        assert guard.violations(SHIPPED_TEXT) == []

    @pytest.mark.skipif(not SHIPPED.is_file(), reason="Klipper repo not beside")
    def test_the_real_shipped_file_is_accepted(self):
        assert guard.violations(SHIPPED.read_text(encoding="utf-8")) == []

    @pytest.mark.parametrize("section", sorted(guard.ALLOWED_SECTION_TYPES))
    def test_an_unlisted_key_in_an_allowed_section_is_refused(self, section):
        # KAN-12652: per-section key allow-list again (a new result key is one
        # reviewed line in ALLOWED_SECTION_KEYS, not open by default).
        assert guard.violations(
            f"[{section}]\nsome_future_result = 1\n")
        assert guard.violations(_auto(f"[{section}]\nsome_future_result = 1"))

    @pytest.mark.parametrize("section", sorted(guard.ALLOWED_SECTION_TYPES))
    def test_every_listed_key_is_accepted(self, section):
        for key in sorted(guard.ALLOWED_SECTION_KEYS[section]):
            assert guard.violations(_auto(f"[{section}]\n{key} = 1")) == [], key

    def test_a_named_profile_is_accepted(self):
        assert guard.violations("[bed_mesh PLA]\nversion = 1\n") == []

    def test_a_plain_comment_with_braces_is_not_a_template(self):
        assert guard.violations("# note {% not code %}\n[probe]\nz_offset = 1\n") == []


REFUSED_SECTIONS = [
    "include x.cfg", "gcode_macro EVIL", "delayed_gcode X",
    "gcode_shell_command X", "homing_override", "save_variables",
    "gcode_button b", "gcode_arcs", "idle_timeout", "respond",
    "filament_switch_sensor f", "filament_motion_sensor f", "printer",
    "mcu", "mcu can0", "stepper_x", "extruder1", "extruder_stepper e",
    "verify_heater extruder", "heater_generic h", "tmc2209 stepper_x",
    "temperature_sensor t", "gcodeanything", "something_macro",
    "menu __main", "safe_z_home", "pause_resume", "fan",
]


class TestRefused:
    @pytest.mark.parametrize("section", REFUSED_SECTIONS)
    def test_bypass_sections_are_refused(self, section):
        assert guard.violations(f"[{section}]\n")
        assert guard.violations(_auto(f"[{section}]\nx = 1"))

    @pytest.mark.parametrize("section", REFUSED_SECTIONS)
    def test_the_deny_list_names_them(self, section):
        stype = section.split()[0].lower()
        assert guard._denied_section(stype), stype

    @pytest.mark.parametrize("variant", [
        "[include x]", "[INCLUDE x]", "[Include\tx]", "[ include x]",
        "[include]", "[ \tinclude\t x ]", "#*# [include x]",
    ])
    def test_include_in_any_spelling(self, variant):
        assert guard.violations(variant + "\n")
        assert guard.violations("[probe]\nz_offset = 1\n" + variant + "\n")

    @pytest.mark.parametrize("text", ["[include", "[include x"])
    def test_a_broken_include_is_unparsable_and_refused(self, text):
        assert guard.violations("[probe]\nz_offset = 1\n" + text + "\n")

    def test_an_indented_header_straight_after_a_header_is_a_section(self):
        assert guard.violations("[probe]\n  [include /etc/passwd]\n")

    # --- the configparser-continuation rule (security review, HIGH 1) -------

    @pytest.mark.parametrize("text", [
        # indented key straight after a header is a NEW key, not a continuation
        "#*# [load_cell_probe]\n#*#   on_calibrate_gcode = SET_HEATER_TEMPERATURE\n",
        "[load_cell_probe]\n  on_calibrate_gcode = M112\n",
        "[load_cell_probe]\n\ton_calibrate_gcode = M112\n",
        "[extruder]\n   max_temp = 900\n",
        "[extruder]\n\tmax_temp = 900\n",
        "#*# [extruder]\n#*# \tmax_temp = 900\n",
        # after a comment or a blank line
        "[probe]\n# c\n  gcode = M112\n",
        "[probe]\n\n  gcode = M112\n",
        # an indented line after a key is a continuation, but key-like text
        # inside a value is refused
        "[probe]\nz_offset = 1\n  gcode = M112\n",
        "[probe]\nz_offset = 1\n\tgcode : M112\n",
        "#*# [probe]\n#*# z_offset = 1\n#*#   gcode = M112\n",
    ])
    def test_indented_keys_cannot_hide_from_the_guard(self, text):
        assert guard.violations(text), text

    def test_the_guard_agrees_with_configparser_on_what_a_key_is(self):
        import configparser
        text = "[load_cell_probe]\n  on_calibrate_gcode = X\n"
        cp = configparser.RawConfigParser(
            strict=False, inline_comment_prefixes=(";", "#"))
        cp.read_string(text)
        assert "on_calibrate_gcode" in cp["load_cell_probe"]
        assert guard.violations(text)

    def test_a_legitimate_multiline_value_is_accepted(self):
        assert guard.violations(
            "[bed_mesh default]\npoints =\n\t  -0.04, -0.12\n\t  0.18, 0.12\n"
        ) == []

    def test_default_section_is_refused(self):
        assert guard.violations("[DEFAULT]\nx = 1\n[probe]\nz_offset = 1\n")

    def test_the_banner_is_not_a_violation(self):
        assert guard.violations(_auto("[probe]\nz_offset = 1")) == []
        assert guard.violations(SHIPPED_TEXT) == []

    @pytest.mark.parametrize("key", [
        "gcode", "runout_gcode", "insert_gcode", "activate_gcode",
        "GCODE", "Press_GCode",
    ])
    def test_gcode_keys_are_refused_in_any_section(self, key):
        for section in ("probe", "extruder", "bed_mesh default"):
            assert guard.violations(f"[{section}]\n{key} = M112\n")
        assert guard.violations(f"[probe]\n{key}:\n  M112\n")

    def test_gcode_key_after_a_colon_in_the_value_is_still_seen(self):
        assert guard.violations("[probe]\ngcode = G1 X:1\n")

    @pytest.mark.parametrize("text", [
        "[probe]\nz_offset = {% if 1 %}1{% endif %}\n",
        "[probe]\nz_offset = {{ printer }}\n",
        "[probe]\nnote =\n  {% do x %}\n",
        "#*# [probe]\n#*# note =\n#*#   {{ 1 }}\n",
    ])
    def test_templates_are_refused_in_any_value(self, text):
        assert guard.violations(text)

    def test_keys_outside_a_section_are_refused(self):
        assert guard.violations("pid_kp = 1\n")
        assert guard.violations("#*# pid_kp = 1\n")

    def test_a_duplicate_section_is_refused(self):
        assert guard.violations("[probe]\nz_offset=1\n[probe]\nz_offset=2\n")
        assert guard.violations(_auto("[probe]\nz_offset=1\n[probe]\nz_offset=2"))

    def test_the_heater_safety_envelope_is_refused(self):
        for key in ("max_temp", "min_temp", "max_power", "heater_power"):
            assert guard.violations(f"[extruder]\n{key} = 1\n")

    def test_a_byte_order_mark_does_not_hide_a_section(self):
        assert guard.violations("\ufeff[include x]\n")

    def test_an_unlisted_section_is_still_refused(self):
        assert guard.violations("[never_heard_of_it]\nx = 1\n")

    def test_the_size_limit_is_kept(self):
        assert guard.MAX_GUARDED_BYTES == 1 << 20


# --- the other layer ------------------------------------------------------

def _cls(endpoint, args, method=RequestType.POST):
    return [a.name for a in policy.classify(endpoint, method, args)]


class TestAccessPolicy:
    @pytest.mark.parametrize("endpoint,args", [
        ("/server/files/upload", {"root": "calibration"}),
        ("/server/files/copy",
         {"source": "calibration/a.cfg", "dest": "calibration/b.cfg"}),
        ("/server/files/move",
         {"source": "gcodes/a.cfg", "dest": "calibration/calibration.cfg"}),
        ("/server/files/directory", {"path": "calibration/x"}),
    ])
    def test_calibration_is_its_own_row_not_config(self, endpoint, args):
        assert _cls(endpoint, args) == ["calibration"]

    @pytest.mark.parametrize("root", ["config", "defaults", "logs", "secrets"])
    def test_other_roots_stay_the_config_row(self, root):
        assert _cls("/server/files/upload", {"root": root}) == ["config"]
        assert _cls("/server/files/copy", {
            "source": f"{root}/a", "dest": "calibration/a"}) == ["config"]

    def test_the_row_is_one_constant_owner_admin_and_any_route(self):
        row = policy.ACTIONS["calibration"]
        assert policy.CALIBRATION_LEVEL == policy.ADMIN
        assert (row.relaxed, row.standard, row.strict) == (
            policy.CALIBRATION_LEVEL,) * 3
        assert not row.home_only
        config = policy.ACTIONS["config"]
        assert config.home_only and config.standard == policy.ADMIN

    @staticmethod
    def _who(level, role=policy.OPERATOR, home=True, may_edit=True):
        # a muon-link caller whose token carries may_edit_calibration
        return policy.Principal(
            "gateway", "device:x", level, role, home, True, may_edit)

    @staticmethod
    def _decide(endpoint, args, principal, st):
        actions = policy.classify(endpoint, RequestType.POST, args)
        return [policy.decide_action(a, principal, st).allowed for a in actions]

    @pytest.mark.parametrize("owner", [
        policy.OWNER_ACCOUNT, policy.OWNER_ORGANISATION])
    @pytest.mark.parametrize("entry", [
        policy.ENTRY_PROTECTED, policy.ENTRY_OPEN])
    def test_admin_may_save_over_lan_and_over_relay(self, owner, entry):
        st = policy.AccessState(entry=entry, owner=owner)
        for home in (True, False):
            who = self._who(policy.ADMIN, home=home)
            # The upload handler passes only root and print to the policy
            # (application.py:1134-1139); a path inside the root never
            # reaches it. A copy names the root in each path.
            for endpoint, args in (
                ("/server/files/upload", {"root": "calibration", "path": ""}),
                ("/server/files/upload", {"root": "calibration"}),
                ("/server/files/copy", {"source": "calibration/a/b.cfg",
                                        "dest": "calibration/c.cfg"}),
            ):
                assert self._decide(endpoint, args, who, st) == [True]

    @pytest.mark.parametrize("level,role", [
        (policy.MEMBER, policy.OPERATOR),
        (policy.SIGNED_IN_GUEST, policy.OPERATOR),
        (policy.SIGNED_OUT_GUEST, policy.OPERATOR),
        (policy.ADMIN, policy.VIEWER),
    ])
    def test_operator_guest_and_viewer_are_refused(self, level, role):
        st = policy.AccessState(
            entry=policy.ENTRY_PROTECTED, owner=policy.OWNER_ORGANISATION)
        who = self._who(level, role)
        assert self._decide(
            "/server/files/upload", {"root": "calibration", "path": ""},
            who, st) == [False]

    def test_the_editors_exact_request_is_the_calibration_row(self):
        """POST /server/files/upload, root=calibration, EMPTY path, no print.
        Before KAN-9561 this was the `config` row (admin and home-only), so
        an admin on a relay was refused: this is the reproducing test."""
        args = {"root": "calibration", "path": ""}
        assert _cls("/server/files/upload", args) == ["calibration"]
        st = policy.AccessState(
            entry=policy.ENTRY_PROTECTED, owner=policy.OWNER_ACCOUNT)
        relay_admin = self._who(policy.ADMIN, policy.OPERATOR, home=False)
        assert self._decide("/server/files/upload", args, relay_admin, st) == [True]
        assert _cls("/server/files/upload",
                    {"root": "calibration", "print": "false"}) == ["calibration"]

    def test_config_and_defaults_are_unchanged_for_a_relay_admin(self):
        st = policy.AccessState(
            entry=policy.ENTRY_PROTECTED, owner=policy.OWNER_ACCOUNT)
        relay_admin = self._who(policy.ADMIN, home=False)
        for root in ("config", "defaults"):
            assert self._decide(
                "/server/files/upload", {"root": root, "path": ""},
                relay_admin, st) == [False]
        home_admin = self._who(policy.ADMIN, home=True)
        assert self._decide(
            "/server/files/upload", {"root": "config", "path": ""},
            home_admin, st) == [True]

    def test_a_muon_link_forwarded_caller_is_allowed(self):
        """muon-link forwards Owner AND Operator as level admin, role operator,
        and never sends a home claim (home=False). The row must not be
        home-only or role-checked, or no relay save could pass; muon-link's
        Owner-only gate is the real boundary between Owner and Operator."""
        row = policy.ACTIONS["calibration"]
        assert not row.home_only and not row.admin_from_away
        st = policy.AccessState(
            entry=policy.ENTRY_PROTECTED, owner=policy.OWNER_ACCOUNT)
        forwarded = policy.Principal(
            "gateway", "device:abcd", policy.ADMIN, policy.OPERATOR, False, True,
            True)
        assert not forwarded.home
        for args in ({"root": "calibration", "path": ""},
                     {"root": "calibration"}):
            assert self._decide(
                "/server/files/upload", args, forwarded, st) == [True]

    def test_a_non_dev_mode_calibration_save_passes_both_layers(self):
        """Neither layer knows about developer mode."""
        st = policy.AccessState(
            entry=policy.ENTRY_PROTECTED, owner=policy.OWNER_ACCOUNT)
        relay_admin = self._who(policy.ADMIN, home=False)
        assert self._decide(
            "/server/files/upload", {"root": "calibration", "path": ""},
            relay_admin, st) == [True]
        assert guard.violations(SHIPPED_TEXT) == []

    def test_gcodes_writes_are_unchanged(self):
        assert _cls("/server/files/upload", {"root": "gcodes"}) == ["files"]
        assert _cls("/server/files/upload", {}) == ["files"]
        assert _cls("/server/files/delete_file",
                    {"path": "gcodes/a.gcode"}, RequestType.DELETE) == [
                        "files_others"]
        # a copy from gcodes into calibration is a calibration write
        assert _cls("/server/files/copy", {
            "source": "gcodes/a.cfg", "dest": "calibration/a.cfg"}
        ) == ["calibration"]


# --- strict path validation (KAN-9561) -------------------------------------

import os

from moonraker.utils.exceptions import ServerError


class _Srv:
    error = ServerError


def _fm(tmp_path):
    # file_manager needs inotify (Linux); skip these on a platform without it
    try:
        from moonraker.components.file_manager.file_manager import FileManager
    except ImportError:
        pytest.skip("file_manager is not importable on this platform")
    cal = tmp_path / "calibration"
    cfg = tmp_path / "config"
    for d in (cal, cfg, tmp_path / "calibration-old"):
        d.mkdir()
    fm = FileManager.__new__(FileManager)
    fm.server = _Srv()
    fm.file_paths = {"calibration": str(cal), "config": str(cfg),
                     "gcodes": str(tmp_path)}
    return fm, cal, cfg


def _symlink(src, dst):
    try:
        os.symlink(src, dst, target_is_directory=os.path.isdir(src))
    except (OSError, NotImplementedError):
        pytest.skip("symlinks not available here")


def _upload(fm, filename, path=""):
    return fm._parse_upload_args({
        "filename": filename, "root": "calibration", "path": path,
        "tmp_file_path": "x"})


class TestStrictCalibrationPaths:
    def test_a_normal_subfolder_and_empty_path_are_allowed(self, tmp_path):
        fm, cal, _ = _fm(tmp_path)
        (cal / "old").mkdir()
        assert _upload(fm, "calibration.cfg")["dest_path"] == str(
            cal / "calibration.cfg")
        assert _upload(fm, "a.cfg", "old")["dest_path"].endswith("a.cfg")
        fm._check_calibration_path("calibration", str(cal))

    def test_a_symlinked_folder_to_config_is_refused(self, tmp_path):
        fm, cal, cfg = _fm(tmp_path)
        _symlink(cfg, cal / "link")
        with pytest.raises(ServerError) as exc:
            _upload(fm, "printer.cfg", "link")
        assert exc.value.status_code == 403

    def test_a_symlinked_file_elsewhere_is_refused(self, tmp_path):
        fm, cal, cfg = _fm(tmp_path)
        (cfg / "printer.cfg").write_text("x")
        _symlink(cfg / "printer.cfg", cal / "calibration.cfg")
        with pytest.raises(ServerError):
            _upload(fm, "calibration.cfg")

    def test_a_symlink_inside_the_root_is_allowed(self, tmp_path):
        fm, cal, _ = _fm(tmp_path)
        (cal / "real").mkdir()
        _symlink(cal / "real", cal / "alias")
        assert _upload(fm, "a.cfg", "alias")

    @pytest.mark.parametrize("path", ["..", "../config", "a/../../config",
                                      "../calibration-old"])
    def test_dotdot_is_refused(self, tmp_path, path):
        fm, cal, _ = _fm(tmp_path)
        with pytest.raises(ServerError):
            _upload(fm, "x.cfg", path)

    def test_an_absolute_filename_cannot_leave_the_root(self, tmp_path):
        fm, cal, cfg = _fm(tmp_path)
        try:
            info = _upload(fm, str(cfg / "printer.cfg"))
        except ServerError:
            return  # refused outright (a drive-letter path on Windows)
        assert os.path.realpath(info["dest_path"]).startswith(
            os.path.realpath(str(cal)))

    def test_a_sibling_with_the_same_prefix_is_refused(self, tmp_path):
        fm, cal, _ = _fm(tmp_path)
        with pytest.raises(ServerError):
            fm._check_calibration_path(
                "calibration", str(tmp_path / "calibration-old" / "a.cfg"))

    def test_other_roots_are_not_affected(self, tmp_path):
        fm, cal, cfg = _fm(tmp_path)
        fm._check_calibration_path("config", str(tmp_path / "elsewhere"))


# --- copy / move / zip into calibration (security review, HIGH 2 + MEDIUM) --

import asyncio

from moonraker.common import WebRequest


class _Lock:
    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return False


class _PastGuard(Exception):
    pass


def _fm_ops(tmp_path):
    fm, cal, cfg = _fm(tmp_path)
    fm.full_access_roots = {"calibration", "config", "gcodes"}
    fm.sync_lock = _Lock()
    fm.file_paths["gcodes"] = str(tmp_path / "gcodes")
    (tmp_path / "gcodes").mkdir()

    def past(*a, **k):
        raise _PastGuard()

    # check_reserved_path is the first call after the calibration guard
    fm.check_reserved_path = past
    return fm, cal


def _req(endpoint, **args):
    return WebRequest(endpoint, args, RequestType.POST)


def _run(fm, handler, req):
    return asyncio.run(getattr(fm, handler)(req))


class _Observer:
    has_fast_observe = False

    def on_item_copy(self, *a, **k):
        return None

    def on_item_move(self, *a, **k):
        return None


class _Loop:
    async def run_in_thread(self, func, *args):
        return func(*args)


def _fm_cm(tmp_path, dev_mode=False):
    """A FileManager that runs a real copy or move end to end: everything
    outside the file operation itself is stubbed."""
    fm, cal = _fm_ops(tmp_path)
    (tmp_path / "defaults").mkdir()
    fm.file_paths["defaults"] = str(tmp_path / "defaults")
    fm.full_access_roots = {"calibration", "gcodes"}
    if dev_mode:
        fm.full_access_roots.add("config")
    fm.check_reserved_path = lambda *a, **k: True
    fm._handle_operation_check = lambda p: True
    fm.fs_observer = _Observer()
    fm.event_loop = _Loop()
    fm._sched_changed_event = lambda *a, **k: {}
    fm.sync_lock.setup = lambda *a, **k: None
    return fm, cal


def _cm(fm, ep, source, dest):
    return _run(fm, "_handle_file_move_copy", _req(ep, source=source, dest=dest))


ATTACK = "#*# [verify_heater extruder]\n#*# max_error = 999999\n"
GOOD = "#*# [probe]\n#*# z_offset = 0.1\n"
EPS = ["/server/files/copy", "/server/files/move"]


class TestCopyMoveZipIntoCalibration:
    @pytest.mark.parametrize("ep", EPS)
    def test_a_bad_file_into_the_folder_itself_is_guarded(self, tmp_path, ep):
        """dest 'calibration' is an existing folder, so the file lands as
        calibration/<source name>. The guard used to see basename(dest)
        ('calibration', no .cfg) and let it through."""
        fm, cal = _fm_cm(tmp_path)
        (tmp_path / "gcodes" / "calibration.cfg").write_text(ATTACK)
        with pytest.raises(ServerError) as exc:
            _cm(fm, ep, "gcodes/calibration.cfg", "calibration")
        assert exc.value.status_code == 403
        assert not (cal / "calibration.cfg").exists()
        assert (tmp_path / "gcodes" / "calibration.cfg").exists()

    @pytest.mark.parametrize("ep", EPS)
    def test_a_good_file_into_the_folder_is_written(self, tmp_path, ep):
        fm, cal = _fm_cm(tmp_path)
        (tmp_path / "gcodes" / "calibration.cfg").write_text(GOOD)
        _cm(fm, ep, "gcodes/calibration.cfg", "calibration")
        assert (cal / "calibration.cfg").read_text() == GOOD
        assert (tmp_path / "gcodes" / "calibration.cfg").exists() == (
            ep.endswith("copy"))
        assert [p.name for p in cal.iterdir()] == ["calibration.cfg"]

    @pytest.mark.parametrize("ep", EPS)
    def test_a_directory_into_calibration_is_refused(self, tmp_path, ep):
        fm, cal = _fm_cm(tmp_path)
        d = tmp_path / "gcodes" / "pack"
        d.mkdir()
        (d / "calibration.cfg").write_text(ATTACK)
        for dest in ("calibration", "calibration/pack"):
            with pytest.raises(ServerError) as exc:
                _cm(fm, ep, "gcodes/pack", dest)
            assert exc.value.status_code == 403
        assert list(cal.iterdir()) == []

    def test_a_renamed_destination_is_still_guarded(self, tmp_path):
        fm, cal = _fm_cm(tmp_path)
        (tmp_path / "gcodes" / "x.txt").write_text(ATTACK)
        with pytest.raises(ServerError):
            _cm(fm, "/server/files/copy", "gcodes/x.txt",
                "calibration/calibration.cfg")

    def test_the_bytes_checked_are_the_bytes_written(self, tmp_path):
        """TOCTOU: swap the source for an attack file the instant the guard
        has passed it. What lands must be the bytes that were checked."""
        fm, cal = _fm_cm(tmp_path)
        src = tmp_path / "gcodes" / "calibration.cfg"
        src.write_text(GOOD)
        real_guard = fm._guard_calibration_write

        def swap_after_guard(path, name):
            real_guard(path, name)
            src.write_text(ATTACK)  # the racing writer

        fm._guard_calibration_write = swap_after_guard
        _cm(fm, "/server/files/copy", "gcodes/calibration.cfg", "calibration")
        assert (cal / "calibration.cfg").read_text() == GOOD
        assert muon_config_guard_violations(
            (cal / "calibration.cfg").read_text()) == []

    def test_the_staged_copy_is_removed(self, tmp_path):
        import glob
        import tempfile
        before = set(glob.glob(os.path.join(
            tempfile.gettempdir(), "muon-calibration-*")))
        fm, cal = _fm_cm(tmp_path)
        (tmp_path / "gcodes" / "a.cfg").write_text(GOOD)
        _cm(fm, "/server/files/copy", "gcodes/a.cfg", "calibration")
        (tmp_path / "gcodes" / "b.cfg").write_text(ATTACK)
        with pytest.raises(ServerError):
            _cm(fm, "/server/files/copy", "gcodes/b.cfg", "calibration")
        after = set(glob.glob(os.path.join(
            tempfile.gettempdir(), "muon-calibration-*")))
        assert after == before

    def test_a_zip_into_calibration_is_refused(self, tmp_path):
        fm, cal = _fm_ops(tmp_path)
        with pytest.raises(ServerError) as exc:
            _run(fm, "_handle_zip_files", _req(
                "/server/files/zip", dest="calibration/a.zip",
                items=["gcodes"]))
        assert exc.value.status_code == 403

    def test_a_zip_elsewhere_is_not_refused_by_this_rule(self, tmp_path):
        fm, cal = _fm_ops(tmp_path)
        with pytest.raises(_PastGuard):
            _run(fm, "_handle_zip_files", _req(
                "/server/files/zip", dest="gcodes/a.zip", items=["gcodes"]))


def muon_config_guard_violations(text):
    return guard.violations(text)


# --- across roots, and every other write endpoint --------------------------


def _fm_roots(tmp_path, dev_mode=False):
    fm, cal = _fm_ops(tmp_path)
    (tmp_path / "defaults").mkdir()
    fm.file_paths["defaults"] = str(tmp_path / "defaults")
    # the config root is writable only while developer mode is on
    fm.full_access_roots = {"calibration", "gcodes"}
    if dev_mode:
        fm.full_access_roots.add("config")
    return fm, cal


class TestAcrossRoots:
    @pytest.mark.parametrize("ep", EPS)
    @pytest.mark.parametrize("root", ["config", "defaults"])
    def test_config_and_defaults_cannot_be_read_out_without_dev_mode(
        self, tmp_path, ep, root
    ):
        fm, cal = _fm_cm(tmp_path, dev_mode=False)
        (tmp_path / root / "printer.cfg").write_text(GOOD)
        with pytest.raises(ServerError) as exc:
            _cm(fm, ep, f"{root}/printer.cfg", "calibration")
        assert exc.value.status_code == 403
        assert "developer mode" in str(exc.value)
        assert list(cal.iterdir()) == []

    def test_the_gate_cannot_be_dodged_by_dotdot_in_the_source(self, tmp_path):
        """file_manager resolves the path first, so 'calibration/../config'
        is the config root."""
        fm, cal = _fm_cm(tmp_path)
        (tmp_path / "config" / "printer.cfg").write_text(GOOD)
        with pytest.raises(ServerError) as exc:
            _cm(fm, "/server/files/copy",
                "calibration/../config/printer.cfg", "calibration")
        assert exc.value.status_code == 403
        assert list(cal.iterdir()) == []

    def test_a_symlinked_folder_cannot_read_config_out(self, tmp_path):
        fm, cal = _fm_cm(tmp_path)
        (tmp_path / "config" / "printer.cfg").write_text(GOOD)
        _symlink(tmp_path / "config", cal / "link")
        with pytest.raises(ServerError) as exc:
            _cm(fm, "/server/files/copy", "calibration/link/printer.cfg",
                "gcodes")
        assert exc.value.status_code == 403
        assert not (tmp_path / "gcodes" / "printer.cfg").exists()

    def test_with_dev_mode_on_the_copy_is_still_content_guarded(self, tmp_path):
        fm, cal = _fm_cm(tmp_path, dev_mode=True)
        (tmp_path / "config" / "printer.cfg").write_text(
            "[printer]\nmax_accel = 1\n")
        with pytest.raises(ServerError):
            _cm(fm, "/server/files/copy", "config/printer.cfg", "calibration")
        (tmp_path / "config" / "good.cfg").write_text(GOOD)
        _cm(fm, "/server/files/copy", "config/good.cfg", "calibration")
        assert (cal / "good.cfg").read_text() == GOOD

    @pytest.mark.parametrize("ep", EPS)
    @pytest.mark.parametrize("dest", ["config", "defaults"])
    def test_nothing_goes_out_of_calibration_into_config_or_defaults(
        self, tmp_path, ep, dest
    ):
        fm, cal = _fm_cm(tmp_path, dev_mode=False)
        (cal / "calibration.cfg").write_text(GOOD)
        with pytest.raises(ServerError):
            _cm(fm, ep, "calibration/calibration.cfg", dest)
        assert list((tmp_path / dest).iterdir()) == []

    @pytest.mark.parametrize("ep", EPS)
    def test_calibration_to_gcodes_and_back_is_allowed(self, tmp_path, ep):
        fm, cal = _fm_cm(tmp_path)
        (cal / "calibration.cfg").write_text(GOOD)
        _cm(fm, ep, "calibration/calibration.cfg", "gcodes")
        assert (tmp_path / "gcodes" / "calibration.cfg").read_text() == GOOD
        (cal / "calibration.cfg").unlink(missing_ok=True)
        _cm(fm, ep, "gcodes/calibration.cfg", "calibration")
        assert (cal / "calibration.cfg").read_text() == GOOD

    def test_a_rename_inside_calibration_to_cfg_is_guarded(self, tmp_path):
        fm, cal = _fm_cm(tmp_path)
        (cal / "notes.txt").write_text(ATTACK)
        with pytest.raises(ServerError) as exc:
            _cm(fm, "/server/files/move", "calibration/notes.txt",
                "calibration/calibration.cfg")
        assert exc.value.status_code == 403
        assert (cal / "notes.txt").exists()
        assert not (cal / "calibration.cfg").exists()


class TestOtherWriteEndpoints:
    def test_mkdir_in_calibration_is_allowed_and_contained(self, tmp_path):
        fm, cal = _fm_roots(tmp_path)
        with pytest.raises(_PastGuard):
            _run(fm, "_handle_directory_request", _req(
                "/server/files/directory", path="calibration/old"))

    def test_mkdir_and_rmdir_through_a_symlink_are_refused(self, tmp_path):
        fm, cal = _fm_roots(tmp_path)
        _symlink(tmp_path / "config", cal / "link")
        for path in ("calibration/link/new", "calibration/link"):
            with pytest.raises(ServerError) as exc:
                _run(fm, "_handle_directory_request", _req(
                    "/server/files/directory", path=path))
            assert exc.value.status_code == 403

    @pytest.mark.parametrize("path", ["calibration/../config/x", "calibration/.."])
    def test_dotdot_directory_requests_do_not_reach_config(self, tmp_path, path):
        fm, cal = _fm_roots(tmp_path)
        fm.check_reserved_path = lambda *a, **k: True
        with pytest.raises(ServerError):
            _run(fm, "_handle_directory_request", _req(
                "/server/files/directory", path=path))

    @pytest.mark.parametrize("path", [
        "calibration", "calibration/", "calibration/.", "calibration//"])
    def test_the_calibration_root_itself_cannot_be_deleted(self, tmp_path, path):
        fm, cal = _fm_roots(tmp_path)
        fm.check_reserved_path = lambda *a, **k: True
        (cal / "calibration.cfg").write_text(GOOD)
        req = WebRequest("/server/files/directory",
                         {"path": path, "force": True}, RequestType.DELETE)
        with pytest.raises(ServerError):
            _run(fm, "_handle_directory_request", req)
        assert (cal / "calibration.cfg").exists()

    def test_delete_file_in_calibration_is_contained(self, tmp_path):
        fm, cal = _fm_roots(tmp_path)
        (tmp_path / "config" / "printer.cfg").write_text(GOOD)
        _symlink(tmp_path / "config", cal / "link")
        with pytest.raises(ServerError) as exc:
            _run(fm, "_handle_file_delete", WebRequest(
                "/server/files/delete_file",
                {"path": "calibration/link/printer.cfg"}, RequestType.DELETE))
        assert exc.value.status_code == 403
        assert (tmp_path / "config" / "printer.cfg").exists()

    def test_delete_file_in_calibration_is_allowed(self, tmp_path):
        fm, cal = _fm_roots(tmp_path)
        (cal / "old.cfg").write_text(GOOD)
        with pytest.raises(_PastGuard):
            _run(fm, "_handle_file_delete", WebRequest(
                "/server/files/delete_file", {"path": "calibration/old.cfg"},
                RequestType.DELETE))

    def test_metadata_endpoints_cannot_reach_calibration(self, tmp_path):
        fm, cal = _fm_roots(tmp_path)
        (cal / "calibration.cfg").write_text(GOOD)
        with pytest.raises(ServerError):
            _run(fm, "_handle_metascan_request", _req(
                "/server/files/metascan",
                filename="../calibration/calibration.cfg"))


class TestTheOwnerClaim:
    """muon-link forwards Owner and Operator both as level admin, role
    operator, home=false. Only its `may_edit_calibration` claim tells them
    apart; absent means refused, so a new Moonraker with an old muon-link
    fails closed."""

    ST = policy.AccessState(
        entry=policy.ENTRY_PROTECTED, owner=policy.OWNER_ACCOUNT)
    REQ = ("/server/files/upload", {"root": "calibration", "path": ""})

    def _allowed(self, principal):
        actions = policy.classify(self.REQ[0], RequestType.POST, self.REQ[1])
        return [policy.decide_action(a, principal, self.ST).allowed
                for a in actions]

    def test_the_claim_true_is_allowed_over_a_relay(self):
        who = policy.Principal(
            "gateway", "d", policy.ADMIN, policy.OPERATOR, False, True, True)
        assert self._allowed(who) == [True]

    def test_admin_operator_without_the_claim_is_refused(self):
        who = policy.Principal(
            "gateway", "d", policy.ADMIN, policy.OPERATOR, False, True)
        assert self._allowed(who) == [False]
        decision = policy.decide_action(
            policy.ACTIONS["calibration"], who, self.ST)
        assert "owner" in decision.reason

    def test_an_old_muon_link_sends_no_claim_and_fails_closed(self):
        from moonraker.components.muon_gateway import (
            GatewayUser, parse_principal)
        fields = parse_principal(
            b'{"client":"ab","principal":"acct:sam","level":"admin",'
            b'"role":"operator","home":false}')
        assert "may_edit_calibration" not in fields
        user = GatewayUser("muon-link:ab", "", source="muon_gateway", **fields)
        assert user.may_edit_calibration is False
        who = policy._gateway_principal(user)
        assert who.level == policy.ADMIN and not who.may_edit_calibration
        assert self._allowed(who) == [False]

    def test_a_new_muon_link_claim_is_carried_through(self):
        from moonraker.components.muon_gateway import (
            GatewayUser, parse_principal)
        fields = parse_principal(
            b'{"client":"ab","level":"admin","role":"operator",'
            b'"may_edit_calibration":true}')
        user = GatewayUser("muon-link:ab", "", source="muon_gateway", **fields)
        who = policy._gateway_principal(user)
        assert who.may_edit_calibration is True
        assert self._allowed(who) == [True]

    @pytest.mark.parametrize("bad", ['"yes"', "1", "null", '"true"'])
    def test_the_claim_must_be_a_real_boolean(self, bad):
        from moonraker.components.muon_gateway import parse_principal
        with pytest.raises(ValueError):
            parse_principal((
                '{"client":"ab","level":"admin","role":"operator",'
                '"may_edit_calibration":%s}' % bad).encode())

    def test_the_claim_needs_a_level_and_a_role(self):
        from moonraker.components.muon_gateway import parse_principal
        with pytest.raises(ValueError):
            parse_principal(b'{"client":"ab","may_edit_calibration":true}')

    def test_a_no_principal_gateway_never_holds_the_claim(self):
        from moonraker.components.muon_gateway import GatewayUser
        user = GatewayUser("muon-link:ab", "", source="muon_gateway",
                           may_edit_calibration=True)
        who = policy._gateway_principal(user)
        assert not who.may_edit_calibration
        assert self._allowed(who) == [False]

    def test_direct_callers_keep_the_admin_rule(self):
        # not a gateway principal: the level alone decides
        admin = policy.Principal(
            "home", "h", policy.ADMIN, policy.OPERATOR, True, True)
        guest = policy.Principal(
            "password", "p", policy.SIGNED_OUT_GUEST, policy.OPERATOR, True,
            True)
        assert self._allowed(admin) == [True]
        assert self._allowed(guest) == [False]

    def test_client_supplied_attributes_are_not_claims(self):
        """Only a token the gateway socket issued counts. A direct caller (or
        one holding any other user object) that merely carries the attribute
        names is a password/home principal, and a gateway-address caller with
        a non-gateway user is not admitted."""
        import ipaddress

        from moonraker import muon_floor
        from moonraker.common import UserInfo

        class Forged(UserInfo):
            access_level = "admin"
            access_role = "operator"
            access_home = True
            may_edit_calibration = True

        forged = Forged("admin", "", source="moonraker",
                        groups=[muon_floor.PANEL_LOGIN_GROUP])
        lan = ipaddress.ip_address("192.168.1.50")
        home = policy.HomeNetwork.from_interface_addresses(
            [("192.168.1.10", 24)])
        who = policy.resolve_principal(
            type("T", (), {"transport_type": type("X", (), {"name": "HTTP"})()})(),
            lan, forged, policy.ENTRY_PROTECTED, home)
        assert who is not None and who.kind != "gateway"
        assert self._allowed(who) == [False]
        sentinel = ipaddress.ip_address("192.0.2.1")
        assert policy.resolve_principal(
            type("T", (), {"transport_type": type("X", (), {"name": "HTTP"})()})(),
            sentinel, forged, policy.ENTRY_PROTECTED, home) is None


# --- review round 3 ---------------------------------------------------------


class TestUploadNames:
    @pytest.mark.parametrize("name", [
        "calibration.cfg/", "calibration.cfg/.", "calibration.cfg//",
        "./calibration.cfg", "sub/calibration.cfg", "..", ".", "", "  ",
        "a\\b.cfg", "../calibration.cfg", "calibration.cfg/..",
    ])
    def test_only_a_plain_single_name_may_be_uploaded(self, tmp_path, name):
        """'calibration.cfg/' abspath()s to calibration/calibration.cfg but
        used to skip the content guard, which tested the raw name's suffix."""
        fm, cal, _ = _fm(tmp_path)
        with pytest.raises(ServerError) as exc:
            _upload(fm, name)
        assert exc.value.status_code == 403

    def test_a_plain_name_is_still_accepted(self, tmp_path):
        fm, cal, _ = _fm(tmp_path)
        for name in ("calibration.cfg", "my profile.cfg", "Backup.CFG"):
            info = _upload(fm, name)
            assert os.path.basename(info["dest_path"]) == name

    def test_the_guard_sees_the_resolved_name(self, tmp_path):
        """finalize path: the staged bytes are judged under the name the file
        will have on disk."""
        fm, cal, _ = _fm(tmp_path)
        info = _upload(fm, "calibration.cfg")
        assert info["dest_path"].endswith("calibration.cfg")


class TestRawPathClassification:
    """Security review: the policy read the root from the raw path, so
    `calibration/../config/x` was the calibration row (not home-only) while
    file_manager wrote config/x. Also KAN-9578."""

    @pytest.mark.parametrize("args", [
        {"source": "gcodes/a.cfg", "dest": "calibration/../config/printer.cfg"},
        {"source": "calibration/../config/printer.cfg", "dest": "gcodes/x"},
        {"source": "calibration/../config/printer.cfg",
         "dest": "calibration/x.cfg"},
        {"source": "gcodes/a.cfg", "dest": "/calibration/../config/printer.cfg"},
        {"source": "gcodes/a.cfg", "dest": "calibration//../config/x"},
        {"source": "gcodes/a.cfg", "dest": "calibration/./../config/x"},
        {"source": "gcodes/a.cfg", "dest": "calibration/../defaults/x"},
        {"source": "gcodes/a.cfg", "dest": "calibration/.."},
        {"source": "gcodes/a.cfg", "dest": "../config/x"},
    ])
    def test_climbing_out_is_the_config_row(self, args):
        for ep in ("/server/files/copy", "/server/files/move"):
            assert _cls(ep, args) == ["config"], args

    def test_zip_and_directory_paths_are_normalised_too(self):
        assert _cls("/server/files/zip", {
            "dest": "gcodes/a.zip", "items": ["calibration/../config"]}
        ) == ["config"]
        assert _cls("/server/files/directory",
                    {"path": "calibration/../config/x"}) == ["config"]
        assert _cls("/server/files/delete_file", {
            "path": "calibration/../config/x"}, RequestType.DELETE) == ["config"]

    def test_a_harmless_dotdot_inside_calibration_is_still_refused_as_config(self):
        # resolves to calibration/b.cfg, but `..` is refused outright
        assert _cls("/server/files/copy", {
            "source": "gcodes/a.cfg", "dest": "calibration/a/../b.cfg"}
        ) == ["config"]

    def test_plain_paths_are_unchanged(self):
        assert _cls("/server/files/copy", {
            "source": "gcodes/a.cfg", "dest": "calibration/old/b.cfg"}
        ) == ["calibration"]
        assert _cls("/server/files/copy", {
            "source": "gcodes/a.gcode", "dest": "gcodes/sub/b.gcode"}
        ) == ["files"]
        assert _cls("/server/files/copy", {
            "source": "gcodes/a.gcode", "dest": "/gcodes/./sub/../b.gcode"}
        ) == ["files"]

    def test_a_relay_owner_cannot_write_config_by_dotdot(self):
        st = policy.AccessState(
            entry=policy.ENTRY_PROTECTED, owner=policy.OWNER_ACCOUNT)
        owner = policy.Principal(
            "gateway", "o", policy.ADMIN, policy.OPERATOR, False, True, True)
        actions = policy.classify("/server/files/copy", RequestType.POST, {
            "source": "gcodes/a.cfg",
            "dest": "calibration/../config/printer.cfg"})
        assert [policy.decide_action(a, owner, st).allowed
                for a in actions] == [False]


# The sections Klipper's SAVE_CONFIG writes on the M1: every
# `configfile.set(...)` in Muon3D_Klipper at the MuonOS pin e033531f (the
# writer set is identical at 315457f2) whose section the M1 core.cfg declares;
# temperature_fan because configfile.py's own comment requires it. (Klipper extras the M1 does not enable -- angle,
# axis_twist_compensation, delta*, endstop_phase, ldc1612, manual_probe,
# probe_eddy_current, temperature_probe -- are deliberately not listed.)
M1_AUTOSAVED = {
    "bed_mesh default": "version = 1\npoints =\n\t  -0.04, -0.12\n\t  0.18, 0.12\n"
                        "x_count = 2\ny_count = 2\nmesh_x_pps = 2\nmesh_y_pps = 2\n"
                        "algo = bicubic\ntension = 0.2\nmin_x = 25.0\nmax_x = 175.0\n"
                        "min_y = 35.0\nmax_y = 131.6",
    "extruder": "control = pid\npid_kp = 17.485\npid_ki = 1.85\npid_kd = 41.308",
    "heater_bed": "control = mpc\nblock_heat_capacity = 319.565\n"
                  "sensor_responsiveness = 0.11\nambient_transfer = 1.19\n"
                  "fan_ambient_transfer = 1.19, 1.5, 1.82",
    "heater_supply heater_bed": "resistance = 14.213",
    "input_shaper": "shaper_type_x = mzv\nshaper_freq_x = 58.8\n"
                    "shaper_type_y = mzv\nshaper_freq_y = 87.8",
    "skew_correction": "xy_skew = 0.0\nxz_skew = 0.0\nyz_skew = 0.0",
    "load_cell_probe": "calibration_gain = 16\nreference_max_load_counts = -415828\n"
                       "z_offset = 0.0\ntrigger_counts = 30000\n"
                       "mesh_trigger_counts = 50000\nmesh_settle = 0.05",
    "temperature_fan toolhead_fan_air":
        "pid_kp = 1.0\npid_ki = 0.5\npid_kd = 0.1",
    "load_cell": "counts_per_gram = 1.2\nreference_tare_counts = 100",
    "bed_tilt": "x_adjust = 0.0\ny_adjust = 0.0\nz_adjust = 0.0",
    "probe": "z_offset = 0.1",
}


class TestKlippersOwnAutosave:
    def test_every_m1_autosaved_section_is_allowed(self):
        for section in M1_AUTOSAVED:
            assert section.split()[0] in guard.ALLOWED_SECTION_TYPES, section

    def test_a_calibration_file_with_all_of_them_is_accepted(self):
        body = "\n".join(f"[{s}]\n{b}\n" for s, b in M1_AUTOSAVED.items())
        assert guard.violations(_auto(body)) == []
        assert guard.violations(body) == []

    @pytest.mark.parametrize("section", sorted(M1_AUTOSAVED))
    def test_each_one_on_its_own(self, section):
        assert guard.violations(_auto(f"[{section}]\n{M1_AUTOSAVED[section]}")) == []

    def test_heater_supply_does_not_open_the_heater_limits(self):
        assert guard.violations(
            "[heater_supply heater_bed]\nresistance = 1\nmax_power = 1\n")


KLIPPER_SAFETY_OPTIONS_AT_PIN = {
    "min_temp", "max_temp", "max_power", "min_extrude_temp",
    "heater_pin", "sensor_pin", "sensor_type", "pwm_cycle_time",
    "max_error", "check_gain_time", "heating_gain", "hysteresis",
    "enable_force_move", "remove_threshold", "attach_threshold",
}


class TestDeniedKeys:
    def test_a_superset_of_klippers_safety_options(self):
        assert guard.DENIED_KEYS >= KLIPPER_SAFETY_OPTIONS_AT_PIN

    @pytest.mark.parametrize("key", sorted(KLIPPER_SAFETY_OPTIONS_AT_PIN))
    def test_each_is_refused_even_in_an_allowed_section(self, key):
        for section in ("extruder", "temperature_fan CPU", "probe"):
            assert guard.violations(f"[{section}]\n{key} = 1\n"), (section, key)

    def test_it_matches_the_sibling_klipper_clone_when_present(self):
        import ast
        path = SHIPPED.parents[2] / "klippy" / "configfile.py"
        if not path.is_file():
            pytest.skip("Klipper clone not beside")
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if (isinstance(node, ast.Assign)
                    and getattr(node.targets[0], "id", "") == "SAFETY_OPTIONS"):
                listed = {c.value for c in ast.walk(node.value)
                          if isinstance(c, ast.Constant)}
                assert guard.DENIED_KEYS >= listed
                return
        pytest.skip("SAFETY_OPTIONS not in this Klipper revision")

    def test_klippers_safety_sections_are_all_refused(self):
        for section in ("verify_heater x", "force_move", "bed_removal_detector",
                        "muon_guard", "contact_guard", "mcu", "gcode_macro x",
                        "delayed_gcode x", "gcode_button x", "idle_timeout"):
            assert guard.violations(f"[{section}]\nx = 1\n"), section

    def test_temperature_fan_is_allowed(self):
        assert guard.violations(_auto(
            "[temperature_fan CPU]\npid_kp = 1\n")) == []


# --- protected files (the D-018 latch, variables.cfg) -----------------------

PROTECTED = ["hotend_fan_latch.state", "hotend_fan_latch.state.trip",
             "variables.cfg"]
VARIANTS = ["{n}", "./{n}", "/{n}", "{n}.", "{n} ", "{N}", "{n}//", ]


def _variants(name):
    out = []
    for v in ("{n}", "./{n}", "sub/../{n}", "{N}", "{n}.", "{n} "):
        out.append(v.format(n=name, N=name.upper()))
    return out


def _paths(name):
    # request paths as a client could send them
    return [f"calibration/{v}" for v in _variants(name)] + [
        f"calibration//{name}", f"calibration/./{name}",
        f"/calibration/{name}",
    ]


def _fm_protected(tmp_path):
    fm, cal = _fm_cm(tmp_path)
    fm.full_access_roots = {"calibration", "gcodes"}
    for n in PROTECTED:
        (cal / n).write_text("data")
    return fm, cal


def _intact(cal):
    return all((cal / n).read_text() == "data" for n in PROTECTED)


class TestProtectedFiles:
    """Klipper reads these from the calibration folder, and a missing latch
    file means "no fault". The same file_manager code serves a relay owner, a
    gateway caller and a direct-LAN admin, so one set of tests covers all
    three; only the route (policy) differs."""

    @pytest.mark.parametrize("name", PROTECTED)
    def test_upload_is_refused(self, tmp_path, name):
        fm, cal, _ = _fm(tmp_path)
        for given in _variants(name):
            if "/" in given:
                continue  # separators are refused by the name rule anyway
            with pytest.raises(ServerError) as exc:
                _upload(fm, given)
            assert exc.value.status_code == 403, given
        with pytest.raises(ServerError):
            _upload(fm, name)

    @pytest.mark.parametrize("name", PROTECTED)
    def test_delete_file_is_refused_in_every_spelling(self, tmp_path, name):
        fm, cal = _fm_protected(tmp_path)
        for path in _paths(name):
            with pytest.raises(ServerError) as exc:
                _run(fm, "_handle_file_delete", WebRequest(
                    "/server/files/delete_file", {"path": path},
                    RequestType.DELETE))
            assert exc.value.status_code == 403, path
        assert _intact(cal)

    @pytest.mark.parametrize("name", PROTECTED)
    @pytest.mark.parametrize("ep", EPS)
    def test_writing_onto_a_protected_name_is_refused(self, tmp_path, ep, name):
        """copy-over and rename-onto, every spelling of the destination."""
        fm, cal = _fm_protected(tmp_path)
        (tmp_path / "gcodes" / "x.cfg").write_text(GOOD)
        for dest in _paths(name):
            (tmp_path / "gcodes" / "x.cfg").write_text(GOOD)
            with pytest.raises(ServerError) as exc:
                _cm(fm, ep, "gcodes/x.cfg", dest)
            assert exc.value.status_code == 403, dest
        assert _intact(cal)

    @pytest.mark.parametrize("name", PROTECTED)
    def test_renaming_off_a_protected_name_is_refused(self, tmp_path, name):
        fm, cal = _fm_protected(tmp_path)
        for src in _paths(name):
            for dest in ("gcodes", "calibration/other.cfg", "calibration/x.txt"):
                with pytest.raises(ServerError) as exc:
                    _cm(fm, "/server/files/move", src, dest)
                assert exc.value.status_code == 403, (src, dest)
        assert _intact(cal)
        assert list((tmp_path / "gcodes").iterdir()) == []

    @pytest.mark.parametrize("name", PROTECTED)
    def test_mkdir_and_rmdir_of_a_protected_name_are_refused(self, tmp_path, name):
        fm, cal = _fm_protected(tmp_path)
        for path in _paths(name):
            with pytest.raises(ServerError) as exc:
                _run(fm, "_handle_directory_request", _req(
                    "/server/files/directory", path=path))
            assert exc.value.status_code == 403, path
            with pytest.raises(ServerError):
                _run(fm, "_handle_directory_request", WebRequest(
                    "/server/files/directory", {"path": path, "force": True},
                    RequestType.DELETE))
        assert _intact(cal)

    @pytest.mark.parametrize("name", PROTECTED)
    def test_a_zip_onto_a_protected_name_is_refused(self, tmp_path, name):
        fm, cal = _fm_protected(tmp_path)
        for path in _paths(name):
            with pytest.raises(ServerError) as exc:
                _run(fm, "_handle_zip_files", _req(
                    "/server/files/zip", dest=path, items=["gcodes"]))
            assert exc.value.status_code == 403, path
        assert _intact(cal)

    @pytest.mark.parametrize("name", PROTECTED)
    def test_a_symlink_pointing_at_a_protected_file_is_caught(self, tmp_path, name):
        fm, cal = _fm_protected(tmp_path)
        _symlink(cal / name, cal / "innocent.cfg")
        with pytest.raises(ServerError):
            _run(fm, "_handle_file_delete", WebRequest(
                "/server/files/delete_file", {"path": "calibration/innocent.cfg"},
                RequestType.DELETE))
        with pytest.raises(ServerError):
            _upload(fm, "innocent.cfg")
        (tmp_path / "gcodes" / "x.cfg").write_text(GOOD)
        with pytest.raises(ServerError):
            _cm(fm, "/server/files/copy", "gcodes/x.cfg",
                "calibration/innocent.cfg")
        with pytest.raises(ServerError):
            _cm(fm, "/server/files/move", "calibration/innocent.cfg", "gcodes")
        assert _intact(cal)

    def test_a_folder_holding_a_non_cfg_file_cannot_be_deleted_or_moved(self, tmp_path):
        fm, cal = _fm_protected(tmp_path)
        (cal / "old").mkdir()
        (cal / "old" / "a.cfg").write_text(GOOD)
        (cal / "old" / "notes.txt").write_text("x")
        req = WebRequest("/server/files/directory",
                         {"path": "calibration/old", "force": True},
                         RequestType.DELETE)
        with pytest.raises(ServerError) as exc:
            _run(fm, "_handle_directory_request", req)
        assert exc.value.status_code == 403
        with pytest.raises(ServerError):
            _cm(fm, "/server/files/move", "calibration/old", "gcodes")
        assert (cal / "old" / "notes.txt").exists()

    def test_the_whole_calibration_folder_cannot_be_deleted(self, tmp_path):
        fm, cal = _fm_protected(tmp_path)
        for path in ("calibration", "calibration/", "calibration/."):
            with pytest.raises(ServerError):
                _run(fm, "_handle_directory_request", WebRequest(
                    "/server/files/directory", {"path": path, "force": True},
                    RequestType.DELETE))
        assert _intact(cal)

    @pytest.mark.parametrize("name", ["notes.txt", "photo.png", "x.state",
                                      "hotend_fan_latch.state.bak", "noext"])
    def test_non_cfg_files_cannot_be_written_deleted_or_renamed(self, tmp_path, name):
        fm, cal = _fm_protected(tmp_path)
        (cal / name).write_text("x")
        with pytest.raises(ServerError):
            _upload(fm, name)
        with pytest.raises(ServerError):
            _run(fm, "_handle_file_delete", WebRequest(
                "/server/files/delete_file", {"path": f"calibration/{name}"},
                RequestType.DELETE))
        (tmp_path / "gcodes" / name).write_text("x")
        with pytest.raises(ServerError):
            _cm(fm, "/server/files/copy", f"gcodes/{name}", "calibration")
        with pytest.raises(ServerError):
            _cm(fm, "/server/files/move", f"calibration/{name}", "gcodes")
        assert (cal / name).exists()

    def test_reads_stay_allowed(self, tmp_path):
        fm, cal = _fm_protected(tmp_path)
        _cm(fm, "/server/files/copy", "calibration/variables.cfg", "gcodes")
        assert (tmp_path / "gcodes" / "variables.cfg").read_text() == "data"
        (cal / "notes.txt").write_text("n")
        _cm(fm, "/server/files/copy", "calibration/notes.txt", "gcodes")
        assert (tmp_path / "gcodes" / "notes.txt").read_text() == "n"

    def test_a_normal_cfg_is_still_writable_movable_and_deletable(self, tmp_path):
        fm, cal = _fm_protected(tmp_path)
        (cal / "calibration.cfg").write_text(GOOD)
        (tmp_path / "gcodes" / "x.cfg").write_text(GOOD)
        _cm(fm, "/server/files/copy", "gcodes/x.cfg", "calibration/y.cfg")
        assert (cal / "y.cfg").read_text() == GOOD
        _cm(fm, "/server/files/move", "calibration/y.cfg", "calibration/z.cfg")
        assert (cal / "z.cfg").exists() and not (cal / "y.cfg").exists()
        # delete goes through the real delete path
        fm.event_loop = _Loop()
        fm.fs_observer.on_item_delete = lambda *a, **k: None
        fm.sync_lock.setup = lambda *a, **k: None
        _run(fm, "_handle_file_delete", WebRequest(
            "/server/files/delete_file", {"path": "calibration/z.cfg"},
            RequestType.DELETE))
        assert not (cal / "z.cfg").exists()
        assert _intact(cal)


class TestDirectLanAdminIsRefusedToo:
    """KAN-9586 (pre-existing): a direct-LAN admin could delete or replace the
    hotend_fan_latch state files and so clear the D-018 latch. The policy
    row lets a direct admin edit calibration (the Admin rule), so the
    protection has to live where it applies to every route: file_manager."""

    def test_the_policy_admits_a_direct_admin_but_file_manager_refuses(self, tmp_path):
        st = policy.AccessState(
            entry=policy.ENTRY_PROTECTED, owner=policy.OWNER_ACCOUNT)
        direct_admin = policy.Principal(
            "home", "lan admin", policy.ADMIN, policy.OPERATOR, True, True)
        for ep, args in (
            ("/server/files/delete_file",
             {"path": "calibration/hotend_fan_latch.state"}),
            ("/server/files/upload", {"root": "calibration"}),
            ("/server/files/move", {
                "source": "calibration/hotend_fan_latch.state.trip",
                "dest": "gcodes"}),
        ):
            method = (RequestType.DELETE if "delete" in ep
                      else RequestType.POST)
            actions = policy.classify(ep, method, args)
            assert [policy.decide_action(a, direct_admin, st).allowed
                    for a in actions] == [True], ep  # the policy lets it in
        fm, cal = _fm_protected(tmp_path)
        for path in ("calibration/hotend_fan_latch.state",
                     "calibration/hotend_fan_latch.state.trip"):
            with pytest.raises(ServerError) as exc:
                _run(fm, "_handle_file_delete", WebRequest(
                    "/server/files/delete_file", {"path": path},
                    RequestType.DELETE))
            assert exc.value.status_code == 403
        with pytest.raises(ServerError):
            _upload(fm, "hotend_fan_latch.state")
        assert _intact(cal)


# --- KAN-9774/KAN-9561: per-section key allow-list ---------------------------
# Keys core.cfg leaves at their defaults are safety settings; they stay
# developer-mode only even inside an allowed section.

_DEV_ONLY = [
    ("heater_bed", "inline_resistor"), ("heater_bed", "pullup_resistor"),
    ("extruder", "inline_resistor"), ("extruder", "pullup_resistor"),
    ("heater_supply heater_bed", "fault_time"),
    ("heater_supply heater_bed", "confirm_time"),
    ("temperature_fan toolhead_fan_air", "off_below"),
    ("temperature_fan toolhead_fan_air", "enable_pin"),
    ("temperature_fan toolhead_fan_air", "max_delta"),
    ("temperature_fan toolhead_fan_air", "control"),
    ("bed_mesh default", "fade_target"),
]


class TestPerSectionKeyAllowList:
    @pytest.mark.parametrize("section,key", _DEV_ONLY)
    def test_safety_keys_are_refused(self, section, key):
        assert guard.violations(f"[{section}]\n{key} = 1\n"), (section, key)
        assert guard.violations(_auto(f"[{section}]\n{key} = 1\n")), (section, key)

    @pytest.mark.parametrize("section,key", [
        ("load_cell_probe", "calibration_gain"),
        ("heater_supply heater_bed", "resistance"),
        ("temperature_fan toolhead_fan_air", "pid_kp"),
        ("temperature_fan toolhead_fan_air", "pid_ki"),
        ("temperature_fan toolhead_fan_air", "pid_kd"),
        ("bed_mesh default", "points"),
    ])
    def test_calibration_results_are_allowed(self, section, key):
        assert guard.violations(_auto(f"[{section}]\n{key} = 1\n")) == []

    def test_every_allowed_section_has_a_key_list_and_back(self):
        assert set(guard.ALLOWED_SECTION_KEYS) == set(guard.ALLOWED_SECTION_TYPES)

    def test_no_key_list_names_a_denied_key(self):
        for stype, keys in guard.ALLOWED_SECTION_KEYS.items():
            assert not (keys & guard.DENIED_KEYS), stype


# --- KAN-12652: every dangerous key, in every spelling ------------------------

_PLAIN_AND_AUTOSAVE = [
    lambda sec, key: f"[{sec}]\n{key} = 1\n",
    lambda sec, key: f"#*# [{sec}]\n#*# {key} = 1\n",
    # an indented #*# block, as an editor may leave it
    lambda sec, key: f"  #*# [{sec}]\n  #*# {key} = 1\n",
    # the section name and key in other cases (configparser lowercases keys)
    lambda sec, key: f"#*# [{sec}]\n#*# {key.upper()} = 1\n",
    lambda sec, key: f"#*# [{sec.upper()}]\n#*# {key} = 1\n",
]


class TestDangerousKeysEverySpelling:
    @pytest.mark.parametrize("section,key", _DEV_ONLY)
    @pytest.mark.parametrize("form", range(len(_PLAIN_AND_AUTOSAVE)))
    def test_refused(self, section, key, form):
        text = _PLAIN_AND_AUTOSAVE[form](section, key)
        assert guard.violations(text), (form, section, key)

    def test_the_two_sensor_wiring_keys_are_refused_for_both_heaters(self):
        for sec in ("heater_bed", "extruder"):
            for key in ("inline_resistor", "pullup_resistor"):
                assert guard.violations(_auto(f"[{sec}]\n{key} = 1"))


# --- KAN-12652: every key a Klipper calibration SAVES passes -----------------
# Each block is what the named flow writes through configfile.set() in
# Muon3D_Klipper (klippy/extras/*.py at origin/HEAD, Dec 2026), as the
# SAVE_CONFIG #*# block holds it (Klipper writes pid_Kp; configparser folds the
# case).

_FLOWS = {
    "PID_CALIBRATE extruder (pid_calibrate.py)":
        "[extruder]\ncontrol = pid\npid_Kp = 17.485\npid_Ki = 1.850\n"
        "pid_Kd = 41.308\n",
    "PID_CALIBRATE heater_bed":
        "[heater_bed]\ncontrol = pid\npid_Kp = 54.0\npid_Ki = 0.8\n"
        "pid_Kd = 600.0\n",
    "PID_CALIBRATE temperature_fan":
        "[temperature_fan toolhead_fan_air]\npid_Kp = 1.000\npid_Ki = 0.500\n"
        "pid_Kd = 0.100\n",
    "MPC_CALIBRATE (control_mpc.py)":
        "[heater_bed]\ncontrol = mpc\nblock_heat_capacity = 319.565\n"
        "sensor_responsiveness = 0.110000\nambient_transfer = 1.19000\n"
        "fan_ambient_transfer = 1.19, 1.5, 1.82\n",
    "BED_MESH_CALIBRATE profile save (bed_mesh.py)":
        "[bed_mesh default]\nversion = 1\npoints =\n"
        "\t  -0.040104, -0.123698\n\t  0.186589, 0.125130\n"
        "x_count = 2\ny_count = 2\nmesh_x_pps = 2\nmesh_y_pps = 2\n"
        "algo = bicubic\ntension = 0.2\nmin_x = 25.0\nmax_x = 175.0\n"
        "min_y = 35.0\nmax_y = 131.6\n",
    "heater_supply resistance (heater_supply.py)":
        "[heater_supply heater_bed]\nresistance = 14.213\n",
    "SHAPER_CALIBRATE (shaper_calibrate.py)":
        "[input_shaper]\nshaper_type_x = mzv\nshaper_freq_x = 58.8\n"
        "shaper_type_y = mzv\nshaper_freq_y = 87.8\n",
    "LOAD_CELL_CALIBRATE (load_cell.py)":
        "[load_cell]\ncounts_per_gram = 1.2\nreference_tare_counts = 100\n",
    "load_cell_probe calibration (load_cell_probe.py)":
        "[load_cell_probe]\ncalibration_gain = 16\n"
        "reference_max_load_counts = -415828\ntrigger_counts = 30000\n"
        "mesh_trigger_counts = 50000\n",
    "probe z_offset (probe.py)": "[probe]\nz_offset = 0.100\n",
    "bed_tilt (bed_tilt.py)":
        "[bed_tilt]\nx_adjust = 0.000000\ny_adjust = 0.000000\n"
        "z_adjust = 0.000000\n",
    "skew_correction (skew_correction.py)":
        "[skew_correction mine]\nxy_skew = 0.0\nxz_skew = 0.0\nyz_skew = 0.0\n",
}


class TestEveryKlipperCalibrationSavePasses:
    @pytest.mark.parametrize("flow", sorted(_FLOWS))
    def test_flow(self, flow):
        body = _FLOWS[flow]
        assert guard.violations(_auto(body)) == [], flow
        assert guard.violations(body) == [], flow


# --- KAN-12652: the shipped calibration.cfg files, and the owner's write -----

_FIXTURES = pathlib.Path(__file__).resolve().parent / "fixtures"
_SHIPPED_FILES = ["calibration_M1.cfg", "calibration_M1-B0.cfg"]


class TestShippedCalibrationFiles:
    @pytest.mark.parametrize("name", _SHIPPED_FILES)
    def test_the_file_passes_the_guard_without_developer_mode(self, name):
        text = (_FIXTURES / name).read_text(encoding="utf-8")
        assert guard.violations(text) == []

    @pytest.mark.parametrize("name", _SHIPPED_FILES)
    def test_an_owner_admin_write_is_accepted_end_to_end(self, tmp_path, name):
        # developer mode off: the config root is not full-access, and the
        # calibration folder takes the write through file_manager's guard
        fm, cal, _ = _fm(tmp_path)
        fm.full_access_roots = {"calibration", "gcodes"}
        dest = cal / "calibration.cfg"
        dest.write_text((_FIXTURES / name).read_text(encoding="utf-8"),
                        encoding="utf-8")
        fm._guard_calibration_write(str(dest), "calibration.cfg")
        # and the policy lets an owner/admin send it with developer mode off
        who = policy.Principal(
            "gateway", "d", policy.ADMIN, policy.OPERATOR, False, True, True)
        st = policy.AccessState(
            entry=policy.ENTRY_PROTECTED, owner=policy.OWNER_ACCOUNT)
        actions = policy.classify(
            "/server/files/upload", RequestType.POST,
            {"root": "calibration", "path": ""})
        assert [policy.decide_action(a, who, st).allowed
                for a in actions] == [True]

    def test_a_dangerous_edit_of_the_shipped_file_is_refused_on_write(
            self, tmp_path):
        fm, cal, _ = _fm(tmp_path)
        text = (_FIXTURES / "calibration_M1.cfg").read_text(encoding="utf-8")
        dest = cal / "calibration.cfg"
        dest.write_text(text + "#*#\n#*# [heater_supply heater_bed]\n"
                        "#*# fault_time = 9999\n", encoding="utf-8")
        with pytest.raises(ServerError) as exc:
            fm._guard_calibration_write(str(dest), "calibration.cfg")
        assert exc.value.status_code == 403
