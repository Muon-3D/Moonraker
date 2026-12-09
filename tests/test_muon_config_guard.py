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
    def test_any_new_key_in_an_allowed_section_is_accepted(self, section):
        assert guard.violations(
            f"[{section}]\nsome_future_result = 1\nother:2\n") == []
        assert guard.violations(_auto(f"[{section}]\nsome_future_result = 1")) == []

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
        "[include", "[include]", "[ \tinclude\t x ]",
        "  [include x]", "#*# [include x]",
    ])
    def test_include_in_any_spelling(self, variant):
        assert guard.violations(variant + "\n")
        assert guard.violations("[probe]\nz_offset = 1\n" + variant + "\n")

    def test_a_section_header_hidden_in_a_continuation_is_refused(self):
        text = "[probe]\nz_offset = 1\n  [include /etc/passwd]\n"
        assert any("include" in v for v in guard.violations(text))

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
        assert guard.violations("[bed_mesh a]\n[bed_mesh  A]\n")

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
    def _who(level, role=policy.OPERATOR, home=True):
        return policy.Principal("gateway", "device:x", level, role, home, True)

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
