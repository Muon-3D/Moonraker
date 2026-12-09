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
# Klipper does guard it, but the guard is a blacklist: ``ConfigAutoSave.
# load_main_config`` (klippy/configfile.py:324-340) rejects a calibration key
# that *core already defines* and accepts everything else.  ``core.cfg`` defines
# ``[verify_heater heater_bed]`` but not ``[verify_heater extruder]``, so
#
#     #*# [verify_heater extruder]
#     #*# max_error = 999999
#
# is a section core does not define, is accepted, and disables thermal-runaway
# protection on the hot end persistently -- it survives reboots, because it is
# a config file rather than a runtime command.
#
# The fix is to invert it: an allowlist of the *sections* calibration is for,
# plus a reviewable deny-list of everything that can run G-code, include
# another file, run a shell command, or change a limit.  Anything else is
# refused at the point of writing.
#
# KAN-9561 (Jack): the folder is editable without developer mode, and inside a
# calibration section EVERY key is allowed.  The per-key lists that used to be
# here refused each new calibration result (calibration_gain, KAN-9241) until
# someone edited this file, and a refused save is a 403 on the user's screen.
# What keeps calibration from becoming a developer-mode back door is not a key
# list; it is that
#   * only calibration sections are allowed at all (ALLOWED_SECTION_TYPES);
#   * the sections that run code are refused by name (DENIED_SECTION_TYPES,
#     DENIED_SECTION_PREFIXES, DENIED_SECTION_SUFFIXES) even though the
#     allow-list would refuse them anyway, so a reviewer can read the rule;
#   * in ANY section a key named ``gcode`` or ending ``_gcode``, and any value
#     carrying a Jinja template, is refused (G-code can hide in a section the
#     allow-list one day grows);
#   * DENIED_KEYS, the heater safety envelope, is refused even in [extruder]
#     and [heater_bed]: Klipper itself rejects those at load, which would stop
#     the printer starting, so refusing the write is the kinder lock.
#
# Note this does not constrain SAVE_CONFIG: Klipper writes the file directly on
# disk and never goes through Moonraker's file API.  The guard applies to human
# and remote edits, which is what CFG-2 is about.

from __future__ import annotations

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
# the Klipper fork, i.e. what SAVE_CONFIG writes on this machine.  Every key is
# allowed inside them (see the header), apart from DENIED_KEYS.
ALLOWED_SECTION_TYPES: FrozenSet[str] = frozenset({
    "bed_mesh",          # "[bed_mesh default]": a saved mesh profile
    "extruder",          # PID / MPC tuning
    "heater_bed",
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
    "resonance_tester", "mcu", "temperature_sensor", "temperature_fan",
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
DENIED_KEYS: FrozenSet[str] = frozenset({
    "max_temp", "min_temp", "max_power", "max_error", "heater_power",
    "cooling_fan", "ambient_temp_sensor", "heater_pin", "sensor_pin",
    "sensor_type", "min_extrude_temp",
})

# Markers of a Jinja template in any value.
_TEMPLATE_MARKERS = ("{%", "{{", "{#")

AUTOSAVE_PREFIX = "#*#"


def _normalise(text: str) -> str:
    return text.replace("\ufeff", "").replace("\x00", "")


def _parse(text: str) -> Tuple[
    List[Tuple[int, str, bool]],
    List[Tuple[int, str, str]],
    List[Tuple[int, str]],
]:
    """Return (section declarations, assignments, template lines).

    Sections are (line number, name, in the autosave block).  They are
    reported separately from the keys because a section can be dangerous with
    no keys at all: ``[include /etc/passwd]`` and a bare ``[gcode_macro X]``
    both do something.

    Both halves of the file are read: Klipper loads only the ``#*#`` autosave
    block from a calibration file today (configfile.py:313-316), but a guard
    that looked at the block alone would be one Klipper change away from being
    wrong.  Continuation lines are read too, and are scanned for templates and
    for anything shaped like a section header: a value must not be a place to
    hide either.
    """
    sections: List[Tuple[int, str, bool]] = []
    assignments: List[Tuple[int, str, str]] = []
    templates: List[Tuple[int, str]] = []
    section = ""
    for lineno, raw in enumerate(_normalise(text).splitlines(), start=1):
        line = raw.rstrip()
        autosave = False
        if line.lstrip().startswith(AUTOSAVE_PREFIX):
            # expose the autosave block's real content
            autosave = True
            line = line.lstrip()[len(AUTOSAVE_PREFIX):]
            if line.startswith(" "):
                line = line[1:]
            if not line.strip():
                continue
        elif not line.strip() or line.lstrip()[0] in "#;":
            continue
        if any(m in line for m in _TEMPLATE_MARKERS):
            templates.append((lineno, section))
        stripped = line.strip()
        if stripped.startswith("["):
            # Also from an indented line: a continuation that looks like a
            # section header is treated as one, never trusted as a value.
            section = stripped[1:].split("]", 1)[0].strip()
            sections.append((lineno, section, autosave))
            continue
        if line[:1].isspace():
            # a continuation of the previous value (bed_mesh points, say)
            continue
        # configparser splits at the EARLIEST of "=" and ":"
        # A line with neither is not an assignment (the SAVE_CONFIG banner).
        cut = [i for i in (stripped.find("="), stripped.find(":")) if i >= 0]
        key = stripped[:min(cut)].strip().lower() if cut else ""
        if key:
            assignments.append((lineno, section, key))
    return sections, assignments, templates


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
    sections, assignments, templates = _parse(text)
    seen: Dict[Tuple[str, bool], int] = {}
    for lineno, section, autosave in sections:
        stype = section_type(section)
        if _denied_section(stype):
            out.append(
                f"line {lineno}: [{section}] is refused: it can run G-code, "
                "include a file, run a command or change a limit"
            )
        elif stype not in ALLOWED_SECTION_TYPES:
            out.append(
                f"line {lineno}: [{section}] is not a calibration section"
            )
        ident = (" ".join(section.lower().split()), autosave)
        if ident in seen:
            out.append(
                f"line {lineno}: [{section}] is declared twice "
                f"(first at line {seen[ident]})"
            )
        else:
            seen[ident] = lineno
    for lineno, section, key in assignments:
        if not section:
            out.append(f"line {lineno}: '{key}' is outside any section")
        elif _is_gcode_key(key):
            out.append(
                f"line {lineno}: [{section}] '{key}' carries G-code, which "
                "calibration never does"
            )
        elif key in DENIED_KEYS:
            out.append(
                f"line {lineno}: [{section}] '{key}' is a safety limit, not "
                "a calibration result"
            )
    for lineno, section in templates:
        out.append(
            f"line {lineno}: a template ('{{%' or '{{{{') is not allowed in "
            "a calibration value"
        )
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
