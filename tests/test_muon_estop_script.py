"""Which G-code scripts are the emergency stop (muon_estop_script).

The table is meant to be copied by every other reader of the same rule.
"""
from __future__ import annotations

import pytest

from moonraker.muon_estop_script import is_emergency_stop_script

# (script, is it the stop)
CASES = [
    ("M112", True),
    ("m112", True),
    ("  M112  ", True),
    ("M112\r", True),
    ("M112\r\nM112\r\n", True),
    ("M112\n", True),
    ("\n\n  M112\n   \n", True),
    ("M112 ; x", True),
    ("M112;x", True),
    ("N M112", True),
    ("N1.5 M112", True),
    ("N%M112", True),
    ("N10#M112", True),
    ("M112 # x", False),
    ("M112/x", False),
    ("M112.5", False),
    ("M112 1", False),
    ("; a note\nM112", True),
    ("# a note\nM112\n; done", False),
    ("N5 M112", True),
    ("n5m112", True),
    ("N5 M112*97", True),
    ("M112*33", True),
    ("M 112", False),
    ("M112 P0", True),
    ("M112 G28", True),  # one line, one command: G28 is a parameter to it
    ("M112\nM112", True),
    ("N3\nM112", True),
    ("", False),
    ("   \n\t\n", False),
    ("; M112", False),
    ("# M112", False),
    ("M1120", False),
    ("M112.0", False),
    ("M11", False),
    ("M112\nG1 X10", False),
    ("G1 X10\nM112", False),
    ("M104 S0\nM112", False),
    ("M112\nG28", False),
    ("G28 ; M112", False),
    ("G28\rM112", False),
    ("M117 M112", False),
    ("SET_LED M112", False),
    ("EMERGENCY", False),
]


@pytest.mark.parametrize("script,stop", CASES)
def test_the_rule(script: str, stop: bool) -> None:
    assert is_emergency_stop_script(script) is stop
