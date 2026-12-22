# MUON -- what a write through the file API is allowed to put in the
# calibration layer.
#
# SPEC CFG-2 / CFG-3, KAN-108 (docs/connectivity/SPEC.md in the MuonOS repo).
#
# The hazard
# ----------
# Klipper is started as ``klippy.py $CORE_CFG -c <printer_data>/calibration/
# calibration.cfg`` (klipper.service.template:21).  The OEM core config is
# root-owned and not writable by the Moonraker user, but the calibration file
# is writable *by design* -- SAVE_CONFIG has to be able to write it -- and
# Moonraker registers that directory as a full-access root
# (file_manager.py:155).  So the calibration file is the one file a network
# client can put content into that Klipper will then load.
#
# The original Klipper guard was a blacklist: it rejected a calibration key
# that *core already defines* and accepted everything else.  ``core.cfg``
# defined ``[verify_heater heater_bed]`` but not ``[verify_heater extruder]``,
# so
#
#     #*# [verify_heater extruder]
#     #*# max_error = 999999
#
# was a section core did not define, was accepted, and disabled thermal-runaway
# protection on the hot end persistently (KAN-108).  The Klipper fork has since
# grown three layers (``find_calibration_conflicts``, configfile.py at the
# MuonOS pin: SAFETY_SECTIONS, SAFETY_OPTIONS, then core's declarations).  This
# module is the second, independent lock, on the WRITE path, so a refused file
# never reaches disk and Klipper never fails to start because of it.
#
# The fix is to invert it: an allowlist of the *sections* calibration is for,
# plus a reviewable deny-list of everything that can run G-code, include
# another file, run a shell command, or change a limit.  Anything else is
# refused at the point of writing.
#
# KAN-9561 (Jack): the folder is editable without developer mode, so a
# calibration result is never a 403 because this file was not edited first --
# but "every key in an allowed section" was too wide.  Keys that core.cfg
# leaves at their defaults are safety settings in disguise: [heater_bed]
# inline_resistor / pullup_resistor (the bed reads cold and overheats unseen),
# [heater_supply] fault_time / confirm_time (the heater fault latch off),
# [temperature_fan] off_below / enable_pin / max_delta, [bed_mesh] fade_target.
# So there are two layers:
#   * ALLOWED_SECTION_KEYS: per section, the keys a calibration run really
#     writes (what SAVE_CONFIG's configfile.set() calls name).  A new result
#     key is one line here, reviewed; it is not open by default;
#   * the second layer, which stays: only calibration sections at all
#     (ALLOWED_SECTION_TYPES); the sections that run code refused by name
#     (DENIED_SECTION_*); a key named ``gcode`` or ending ``_gcode`` and any
#     Jinja template refused in ANY section; and DENIED_KEYS, the heater safety
#     envelope, refused even if a key list one day names it (Klipper itself
#     rejects those at load, which would stop the printer starting).
#
# Note this does not constrain SAVE_CONFIG: Klipper writes the file directly on
# disk and never goes through Moonraker's file API.  The guard applies to human
# and remote edits, which is what CFG-2 is about.

from __future__ import annotations

import configparser
import re
from typing import Dict, FrozenSet, List, Tuple

# The file_manager root that Klipper reads (file_manager.py:155).  CFG-3: this
# is covered explicitly rather than by inheritance, because calibration.cfg is
# excluded from the developer-mode clone (aux_api/dev_mode_routes.py) and is
# therefore live in *both* modes -- the dev-mode boundary does not cover it.
GUARDED_ROOT = "calibration"

# Refuse outright above this rather than reading it.  The vhost allows 1 GiB
# uploads (client_max_body_size in fluidd.nginx.template) and the guard has to
# read what it validates, so without a bound a "calibration file" is a way to
# make Moonraker allocate a gigabyte.  Klipper configs are a few KB; the
# shipped calibration.cfg is under 3 KB.
MAX_GUARDED_BYTES = 1 << 20  # 1 MiB

# The sections calibration is for: the set of ``configfile.set()`` targets in
# the Klipper fork, i.e. what SAVE_CONFIG writes on this machine.  Inside each,
# only the keys listed in ALLOWED_SECTION_KEYS (below) are allowed, and never
# a DENIED_KEYS entry (see the header).
ALLOWED_SECTION_TYPES: FrozenSet[str] = frozenset({
    "bed_mesh",          # "[bed_mesh default]": a saved mesh profile
    "extruder",          # PID / MPC tuning
    "heater_bed",
    "heater_supply",     # [heater_supply heater_bed]: saves `resistance`
    "temperature_fan",   # PID coefficients; Klipper's own comment (configfile.py
                         # SAFETY_SECTIONS) says this section must stay allowed
    "input_shaper",
    "bed_tilt",
    "skew_correction",
    "load_cell",
    "load_cell_probe",   # incl. calibration_gain, trigger counts, z_offset
    "probe",
})

# Sections refused BY NAME.  The allow-list above already refuses all of these;
# the constants exist so the rule is written down where a reviewer reads it.
# Anything that can run G-code, include another file, run a shell command or
# change a limit belongs here.
DENIED_SECTION_TYPES: FrozenSet[str] = frozenset({
    # include other files
    "include",
    # run G-code
    "gcode_macro", "delayed_gcode", "gcode_button", "gcode_arcs",
    "homing_override", "safe_z_home", "idle_timeout", "respond",
    "pause_resume", "display_status", "menu", "display_template",
    "display_data", "display_glyph", "bed_screws", "screws_tilt_adjust",
    "z_tilt", "quad_gantry_level", "z_tilt_ng", "firmware_retraction",
    "exclude_object", "force_move", "save_variables", "virtual_sdcard",
    "filament_switch_sensor", "filament_motion_sensor",  # runout_gcode etc.
    # run a shell command
    "gcode_shell_command",
    # limits, hardware description, and the safety envelope
    "printer", "verify_heater", "heater_generic", "heater_fan",
    "controller_fan", "fan", "fan_generic", "output_pin", "servo",
    "manual_stepper", "extruder_stepper", "danger_options", "board_pins",
    "resonance_tester", "mcu", "temperature_sensor",
    # Klipper's SAFETY_SECTIONS (configfile.py at the MuonOS pin)
    "bed_removal_detector", "muon_guard", "contact_guard",
})

# Prefix / suffix rules, for sections the exact names above cannot list.  Any
# section type that starts ``gcode``, ends ``_macro`` or is a numbered
# extruder, stepper, tmc driver or mcu is refused.
DENIED_SECTION_PREFIXES: Tuple[str, ...] = (
    "gcode", "delayed", "stepper_", "tmc", "mcu", "extruder_", "led",
    "neopixel", "dotstar", "display", "filament_", "include",
)
DENIED_SECTION_SUFFIXES: Tuple[str, ...] = ("_macro", "_gcode")
_NUMBERED_EXTRUDER = re.compile(r"^extruder\d+$")

# The heater safety envelope and hardware description.  Refused in every
# section, including the allowed [extruder] and [heater_bed].
#
# A superset of Klipper's own SAFETY_OPTIONS (configfile.py at the MuonOS
# pin), which it refuses at load in any section: refusing the write here keeps
# a bad save from stopping the printer starting.  The extras (heater_power,
# cooling_fan, ambient_temp_sensor) are the MPC hardware description.
KLIPPER_SAFETY_OPTIONS: FrozenSet[str] = frozenset({
    "min_temp", "max_temp", "max_power", "min_extrude_temp",
    "heater_pin", "sensor_pin", "sensor_type", "pwm_cycle_time",
    "max_error", "check_gain_time", "heating_gain", "hysteresis",
    "enable_force_move", "remove_threshold", "attach_threshold",
})
DENIED_KEYS: FrozenSet[str] = KLIPPER_SAFETY_OPTIONS | frozenset({
    "heater_power", "cooling_fan", "ambient_temp_sensor",
})

# PID and MPC model constants, written by heaters.py and control_mpc.py.
# Deliberately absent: max_temp, min_temp, max_power, max_error, heater_power,
# cooling_fan, ambient_temp_sensor (the safety envelope and the hardware
# description), and the sensor wiring (inline_resistor, pullup_resistor).
_HEATER_TUNING: FrozenSet[str] = frozenset({
    "control",
    "pid_kp", "pid_ki", "pid_kd", "pid_version",
    "block_heat_capacity", "sensor_responsiveness",
    "ambient_transfer", "fan_ambient_transfer",
    "filament_density", "filament_heat_capacity",
})

# Per allowed section, the keys a calibration result writes.  Every section in
# ALLOWED_SECTION_TYPES has an entry (a test holds the two in step).
ALLOWED_SECTION_KEYS: Dict[str, FrozenSet[str]] = {
    # bed_mesh.py saves a profile section, e.g. "[bed_mesh default]".  Not
    # fade_target / fade_start / fade_end: those are config, not the profile.
    "bed_mesh": frozenset({
        "version", "points", "x_count", "y_count",
        "mesh_x_pps", "mesh_y_pps", "algo", "tension",
        "min_x", "max_x", "min_y", "max_y",
    }),
    "extruder": _HEATER_TUNING,
    "heater_bed": _HEATER_TUNING,
    # [heater_supply heater_bed] saves only the measured resistance, not
    # fault_time / confirm_time (the heater fault latch).
    "heater_supply": frozenset({"resistance"}),
    # PID autotune only (pid_calibrate.py writes pid_Kp/Ki/Kd; the guard
    # lowercases keys).  Not `control` -- no flow writes it here and Klipper
    # rejects it -- nor off_below, enable_pin, max_delta, target_temp...
    "temperature_fan": frozenset({"pid_kp", "pid_ki", "pid_kd"}),
    "input_shaper": frozenset({
        "shaper_type_x", "shaper_freq_x", "damping_ratio_x",
        "shaper_type_y", "shaper_freq_y", "damping_ratio_y",
    }),
    "bed_tilt": frozenset({"x_adjust", "y_adjust", "z_adjust"}),
    "skew_correction": frozenset({"xy_skew", "xz_skew", "yz_skew"}),
    "load_cell": frozenset({"counts_per_gram", "reference_tare_counts"}),
    # trigger_counts, mesh_trigger_counts and mesh_settle: per-printer probe
    # triggers (Muon3D_Klipper#157).  calibration_gain: the ADC gain those
    # counts were saved at (Muon3D_Klipper#185; 0e20175 on master).
    "load_cell_probe": frozenset({
        "z_offset", "reference_max_load_counts",
        "counts_per_gram", "reference_tare_counts", "trigger_phase",
        "trigger_counts", "mesh_trigger_counts", "mesh_settle",
        "calibration_gain",
    }),
    "probe": frozenset({"z_offset"}),
}

# Files in the calibration folder that Klipper reads or writes itself but that
# are NOT calibration configs.  Nothing may write, delete, rename onto or off,
# or make a directory of these names, by any route (every route reaches the
# same file_manager code).  At the MuonOS Klipper pin (e033531f):
#   variables.cfg                  [save_variables] filename (core.cfg:58-59)
#   hotend_fan_latch.state         [hotend_fan_latch] state_file (core.cfg:64-65)
#   hotend_fan_latch.state.trip    the trip marker, state_file + '.trip'
#                                  (hotend_fan_latch.py:18).  A missing state
#                                  file means "no fault", so deleting or
#                                  replacing either clears the D-018 latch
#                                  without the heatsink check.
# calibration.cfg is the one file Klipper loads as config (klippy -c, see
# klipper.service.template) and is NOT protected: it is what this module
# guards the CONTENT of.  Matching is on the resolved path, casefolded, with
# trailing dots and spaces ignored.
PROTECTED_FILES: FrozenSet[str] = frozenset({
    "variables.cfg",
    "hotend_fan_latch.state",
    "hotend_fan_latch.state.trip",
})

CALIBRATION_SUFFIX = ".cfg"


def _fold(part: str) -> str:
    return part.rstrip(". ").casefold()


def is_protected(relative_path: str) -> bool:
    """Whether a path relative to the calibration root names a protected file
    (only at the root: the files Klipper reads are at fixed root paths)."""
    parts = [p for p in relative_path.replace("\\", "/").split("/")
             if p not in ("", ".")]
    return len(parts) == 1 and _fold(parts[0]) in PROTECTED_FILES


def writable_name(name: str) -> bool:
    """Default-deny: only a plain `*.cfg` may be written in calibration."""
    return name.lower().endswith(CALIBRATION_SUFFIX)


# Markers of a Jinja template in any value.
_TEMPLATE_MARKERS = ("{%", "{{")

AUTOSAVE_PREFIX = "#*#"


# The banner SAVE_CONFIG writes at the top of the autosave block.  Klipper
# consumes it as the block's header (configfile.py AUTOSAVE_HEADER); it is not
# configuration.
_AUTOSAVE_BANNER = (
    "<---------------------- SAVE_CONFIG ---------------------->",
    "DO NOT EDIT THIS BLOCK OR BELOW. The contents are auto-generated.",
)

# A line inside a multi-line value that reads like ``key = value``.  Real
# calibration values (bed_mesh points) are numbers; text shaped like an
# assignment is a smuggled key.
_KEYLIKE = re.compile(r"^\s*[A-Za-z_][\w.\- ]*\s*[=:]")


def _normalise(text: str) -> str:
    return text.replace("\ufeff", "").replace("\x00", "")


def _views(text: str) -> Tuple[List[str], List[str]]:
    """Split a file into its plain half and its ``#*#`` autosave half.

    Both halves are checked: Klipper loads only the autosave block from a
    calibration file today (configfile.py), but a guard that read only that
    block would be one Klipper change away from being wrong.  The autosave
    half has its ``#*# `` prefix removed as ConfigAutoSave._find_autosave_data
    does (``line[4:]``), and the banner is dropped.
    """
    plain: List[str] = []
    auto: List[str] = []
    for raw in _normalise(text).split("\n"):
        line = raw.rstrip("\r")
        if line.lstrip().startswith(AUTOSAVE_PREFIX):
            body = line.lstrip()[len(AUTOSAVE_PREFIX):]
            if body.startswith(" "):
                body = body[1:]
            if body in _AUTOSAVE_BANNER:
                continue
            auto.append(body)
        else:
            plain.append(line)
    return plain, auto


def _strip_comments(lines: List[str]) -> List[str]:
    # configfile.py _parse_config / append_fileconfig: everything from the
    # first '#' on a line is dropped before configparser sees it.
    out = []
    for line in lines:
        pos = line.find("#")
        out.append(line[:pos] if pos >= 0 else line)
    return out


def _load(lines: List[str], strict: bool = False) -> configparser.RawConfigParser:
    """Parse exactly as Klipper does (configfile.py _create_fileconfig):
    RawConfigParser(strict=False, inline_comment_prefixes=(';', '#')), fed the
    comment-stripped text.  configparser itself decides what is a key, a
    continuation or a section; this module does not second-guess it.  (A
    hand-written parser here once treated every indented line as a
    continuation, which configparser does not do straight after a header.)"""
    parser = configparser.RawConfigParser(
        strict=strict, inline_comment_prefixes=(";", "#"))
    parser.read_string("\n".join(_strip_comments(lines)))
    return parser


def section_type(section: str) -> str:
    """"bed_mesh default" -> "bed_mesh"; "verify_heater extruder" -> "verify_heater"."""
    parts = section.split()
    return parts[0].lower() if parts else ""


def _denied_section(stype: str) -> bool:
    if stype in ALLOWED_SECTION_TYPES:
        return False
    return (
        stype in DENIED_SECTION_TYPES
        or stype.startswith(DENIED_SECTION_PREFIXES)
        or stype.endswith(DENIED_SECTION_SUFFIXES)
        or bool(_NUMBERED_EXTRUDER.match(stype))
    )


def _is_gcode_key(key: str) -> bool:
    return key == "gcode" or key.endswith("_gcode")


def violations(text: str) -> List[str]:
    """Every reason this content may not be written to the calibration layer."""
    out: List[str] = []
    for half, lines in zip(("file", "autosave block"), _views(text)):
        if not any(ln.strip() for ln in _strip_comments(lines)):
            continue
        try:
            parser = _load(lines)
        except configparser.Error as e:
            # Klipper refuses it too, and an unparsable file is not one this
            # guard can vouch for.
            out.append(f"the {half} cannot be parsed: "
                       f"{' '.join(str(e).split())[:160]}")
            continue
        try:
            _load(lines, strict=True)
        except configparser.DuplicateSectionError as e:
            out.append(f"[{e.section}] is declared twice in the {half}")
        except configparser.DuplicateOptionError as e:
            out.append(f"[{e.section}] '{e.option}' is set twice")
        except configparser.Error:
            pass
        if parser.defaults():
            out.append(
                "[DEFAULT] is not allowed: its keys would apply to every "
                "section")
        for section in parser.sections():
            stype = section_type(section)
            if _denied_section(stype):
                out.append(
                    f"[{section}] is refused: it can run G-code, include a "
                    "file, run a command or change a limit"
                )
            elif stype not in ALLOWED_SECTION_TYPES:
                out.append(f"[{section}] is not a calibration section")
            for key, value in parser.items(section):
                key = key.lower()
                if _is_gcode_key(key):
                    out.append(
                        f"[{section}] '{key}' carries G-code, which "
                        "calibration never does")
                elif key in DENIED_KEYS:
                    out.append(
                        f"[{section}] '{key}' is a safety limit, not a "
                        "calibration result")
                elif (stype in ALLOWED_SECTION_KEYS
                      and key not in ALLOWED_SECTION_KEYS[stype]):
                    out.append(
                        f"[{section}] '{key}' is not a calibration result "
                        "this section saves")
                if any(m in key or m in value for m in _TEMPLATE_MARKERS):
                    out.append(
                        f"[{section}] '{key}': a template is not allowed in "
                        "a calibration value")
                for extra in value.split("\n")[1:]:
                    if _KEYLIKE.match(extra):
                        out.append(
                            f"[{section}] '{key}': a key-like line inside a "
                            "value is not allowed")
                        break
    return out


def rejection_message(filename: str, found: List[str]) -> str:
    listed = "; ".join(found[:8])
    if len(found) > 8:
        listed += f"; and {len(found) - 8} more"
    return (
        f"'{filename}' was refused: the calibration layer accepts only "
        f"calibration results, and this write does not qualify -- {listed}. "
        "Safety-relevant configuration lives in the read-only OEM config and "
        "is changed only in developer mode, at the machine."
    )
