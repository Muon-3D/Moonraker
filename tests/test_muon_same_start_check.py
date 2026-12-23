"""KAN-1794: a print started from a file is checked the same way however it is
started."""
from __future__ import annotations

import asyncio
import pathlib
from typing import Any, Dict, List, Optional

import pytest

from moonraker.common import WebRequest
from moonraker.components import (gcode_preprocessor, klippy_apis,
                                  klippy_connection)
from moonraker.muon_access_files import printed_files
from moonraker.muon_gcode_line import klipper_line
from moonraker.utils.exceptions import ServerError

REFUSED = "This file cannot be printed: out of bounds"


class _Loop:
    async def run_in_thread(self, func: Any, *args: Any) -> Any:
        return func(*args)


class _FileManager:
    def __init__(self, root: pathlib.Path) -> None:
        self.root = str(root)

    def get_directory(self, name: str) -> str:
        return self.root


class _Guard(gcode_preprocessor.GCodePreprocessorComponent):
    """The real print-time check; only the external program is replaced."""

    def __init__(self, server: _Server) -> None:
        self.server = server  # type: ignore
        self.processed: List[str] = []
        self.marked: List[str] = []

    def verify_bytes(self, data: bytes) -> bool:
        return data.startswith(b"; marked")

    async def process_path(self, path: str) -> None:
        name = pathlib.Path(path).name
        self.processed.append(name)
        if name.lower().startswith("bad"):
            raise ServerError(REFUSED, 422)


class _Server:
    error = ServerError

    def __init__(self, root: pathlib.Path) -> None:
        self.components: Dict[str, Any] = {"file_manager": _FileManager(root)}
        self.events: List[str] = []

    def lookup_component(self, name: str, default: Any = None) -> Any:
        return self.components.get(name, default)

    def get_event_loop(self) -> _Loop:
        return _Loop()

    def send_event(self, event: str, *args: Any) -> None:
        self.events.append(event)


class _Klippy(klippy_connection.KlippyConnection):
    """The real request path, up to the socket."""

    def __init__(self, server: _Server) -> None:
        self.server = server  # type: ignore
        self.sent: List[Dict[str, Any]] = []
        self._waiting_scripts = {}
        self._last_limit_log = {}

    def is_connected(self) -> bool:
        return True

    async def _request_standard(
        self, web_request: WebRequest, timeout: Optional[float] = None
    ) -> Any:
        self.sent.append(dict(web_request.get_args()))
        return "ok"

    async def wait_started(self, timeout: float = 20.) -> bool:
        return True


class _Printer:
    def __init__(self, root: pathlib.Path) -> None:
        (root / "good.gcode").write_bytes(b"; marked\nG28\n")
        (root / "bad.gcode").write_bytes(b"G28\n")
        (root / "new.gcode").write_bytes(b"G28\n")
        (root / "bad two.gcode").write_bytes(b"G28\n")
        self.server = _Server(root)
        self.guard = _Guard(self.server)
        self.klippy = _Klippy(self.server)
        self.server.components["gcode_preprocessor"] = self.guard
        self.server.components["klippy_connection"] = self.klippy
        self.apis = klippy_apis.KlippyAPI.__new__(klippy_apis.KlippyAPI)
        self.apis.server = self.server  # type: ignore
        self.apis.klippy = self.klippy

    def script(self, script: str) -> Any:
        return asyncio.run(self.klippy.request(
            WebRequest("gcode/script", {"script": script})))

    def start(self, filename: str) -> Any:
        return asyncio.run(self.apis.start_print(filename))


@pytest.fixture
def printer(tmp_path: pathlib.Path) -> _Printer:
    return _Printer(tmp_path)


@pytest.mark.parametrize("script", [
    "SDCARD_PRINT_FILE FILENAME=bad.gcode",
    'SDCARD_PRINT_FILE FILENAME="bad two.gcode"',
    "sdcard_print_file filename='/bad.gcode' ; now",
    "N7 SDCARD_PRINT_FILE FILENAME=bad.gcode*12",
    "SDCARD_PRINT_FILE EXTRA=1 FILENAME=bad.gcode",
    "M23 bad.gcode",
    "m23 /bad.gcode",
    "M23 bad two.gcode\nM24",
    "N3 M23 bad.gcode*71",
    "G28\nSDCARD_PRINT_FILE FILENAME=bad.gcode\nM117 go",
    "SDCARD_PRINT_FILE FILENAME=good.gcode\r\nM23 bad.gcode",
    "SDCARD_PRINT_FILE FILENAME=BAD.GCODE",
])
def test_script_refused_and_not_sent(printer: _Printer, script: str) -> None:
    with pytest.raises(ServerError) as exc:
        printer.script(script)
    assert str(exc.value) == REFUSED and exc.value.status_code == 422
    assert printer.klippy.sent == []
    assert printer.server.events == []


@pytest.mark.parametrize("script", [
    "SDCARD_PRINT_FILE FILENAME=good.gcode",
    'sdcard_print_file FILENAME="/good.gcode" X=2',
    "M23 good.gcode\nM24",
    "SDCARD_PRINT_FILE FILENAME=new.gcode",
    "M23 missing.gcode",
])
def test_script_sent(printer: _Printer, script: str) -> None:
    assert printer.script(script) == "ok"
    assert [a["script"] for a in printer.klippy.sent] == [script]


def test_unmarked_file_is_processed_before_it_is_sent(
    printer: _Printer
) -> None:
    printer.script("M23 new.gcode")
    assert printer.guard.processed == ["new.gcode"]


@pytest.mark.parametrize("script", [
    "G28", "CANCEL_PRINT", "M112", "M24", "SDCARD_RESET_FILE",
    "M117 SDCARD_PRINT_FILE FILENAME=bad.gcode",
    "; SDCARD_PRINT_FILE FILENAME=bad.gcode",
    "M231 bad.gcode",
])
def test_other_scripts_unaffected(printer: _Printer, script: str) -> None:
    printer.script(script)
    assert printer.guard.processed == []
    assert [a["script"] for a in printer.klippy.sent] == [script]


def test_print_start_checks_once_and_refuses_the_same(
    printer: _Printer
) -> None:
    with pytest.raises(ServerError) as exc:
        printer.start("bad.gcode")
    assert str(exc.value) == REFUSED and printer.klippy.sent == []
    printer.start("new.gcode")
    assert printer.guard.processed == ["bad.gcode", "new.gcode"]
    assert printer.klippy.sent[0]["script"] == (
        'SDCARD_PRINT_FILE FILENAME="new.gcode"')
    # The next caller's identical script is checked for itself
    printer.script('SDCARD_PRINT_FILE FILENAME="new.gcode"')
    assert printer.guard.processed[-1] == "new.gcode"
    assert len(printer.guard.processed) == 3


def test_without_the_preprocessor_a_script_goes_through(
    printer: _Printer
) -> None:
    del printer.server.components["gcode_preprocessor"]
    printer.script("SDCARD_PRINT_FILE FILENAME=bad.gcode")
    printer.start("bad.gcode")
    assert len(printer.klippy.sent) == 2


def test_slow_check_does_not_start_late(
    printer: _Printer, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(klippy_connection, "START_TIME", -1.)
    with pytest.raises(ServerError) as exc:
        printer.script("SDCARD_PRINT_FILE FILENAME=good.gcode")
    assert str(exc.value) == klippy_connection.TOO_SLOW
    assert printer.klippy.sent == []


def test_start_time_runs_from_the_request(printer: _Printer) -> None:
    printer.script("SDCARD_PRINT_FILE FILENAME=good.gcode")
    assert "start_by" in printer.klippy.sent[0]


def test_printed_files() -> None:
    assert printed_files('SDCARD_PRINT_FILE FILENAME="a;b.gcode"') == [
        "a;b.gcode"]
    assert printed_files("M23 a.gcode\nSDCARD_PRINT_FILE FILENAME=b.gcode") == [
        "a.gcode", "b.gcode"]
    assert printed_files(None) == []


def test_a_name_in_another_case_is_found(tmp_path: pathlib.Path) -> None:
    (tmp_path / "Sub").mkdir()
    (tmp_path / "Sub" / "Part.gcode").write_bytes(b"G28\n")
    assert gcode_preprocessor._other_case(str(tmp_path), "sub/PART.GCODE") == [
        str(tmp_path / "Sub" / "Part.gcode")]


def _sent(printer: _Printer) -> List[str]:
    return [a["script"] for a in printer.klippy.sent]


@pytest.mark.parametrize("stop", [
    "CANCEL_PRINT", "M112", "TURN_OFF_HEATERS", "M84", "M18", "RESTART",
    "FIRMWARE_RESTART", "CANCEL_AND_CLOSE", "NOZZLE_WIPE_SMART_STOP",
    "M104 S0", "SET_HEATER_TEMPERATURE HEATER=extruder TARGET=0",
])
def test_stop_is_sent_and_refused_start_is_not(
    printer: _Printer, stop: str
) -> None:
    with pytest.raises(ServerError) as exc:
        printer.script(f"SDCARD_PRINT_FILE FILENAME=bad.gcode\n{stop} ; now")
    reason = {"M112": "the printer was stopped",
              "RESTART": "the printer was restarted",
              "FIRMWARE_RESTART": "the printer was restarted"}.get(stop, REFUSED)
    assert str(exc.value) == f"Sent: {stop}. Not sent: the print start: {reason}"
    assert _sent(printer) == [stop]


def test_stop_and_other_lines(printer: _Printer) -> None:
    with pytest.raises(ServerError) as exc:
        printer.script("G28\nCANCEL_PRINT\nM23 bad.gcode\nM24\nM84")
    assert str(exc.value) == (
        f"Sent: CANCEL_PRINT, M84. Not sent: the print start: {REFUSED}")
    assert exc.value.status_code == 422
    assert _sent(printer) == ["CANCEL_PRINT\nM84"]


def test_stop_then_good_start(printer: _Printer) -> None:
    printer.script("CANCEL_PRINT\nSDCARD_PRINT_FILE FILENAME=good.gcode")
    assert _sent(printer) == [
        "CANCEL_PRINT", "SDCARD_PRINT_FILE FILENAME=good.gcode"]
    assert "start_by" not in printer.klippy.sent[0]
    assert "start_by" in printer.klippy.sent[1]


@pytest.mark.parametrize("stop, at_check", [
    ("CANCEL_PRINT", [["CANCEL_PRINT"]]),
    # An emergency stop never waits for a file to be processed
    ("M112", []),
])
def test_stop_goes_before_the_file_is_read(
    printer: _Printer, stop: str, at_check: List[List[str]]
) -> None:
    order: List[List[str]] = []

    async def check(filename: str) -> None:
        order.append(_sent(printer))
        raise ServerError(REFUSED, 422)

    printer.guard.ensure_verified = check  # type: ignore
    with pytest.raises(ServerError):
        printer.script(f"M23 new.gcode\n{stop}")
    assert order == at_check
    assert _sent(printer) == [stop]


def test_stops_take_no_slot(printer: _Printer) -> None:
    key = "moonraker"
    full = klippy_connection.MAX_WAITING_SCRIPTS
    printer.klippy._waiting_scripts = {key: full}
    with pytest.raises(ServerError) as exc:
        printer.script("CANCEL_PRINT\nSDCARD_PRINT_FILE FILENAME=good.gcode")
    assert str(exc.value).startswith(
        "Sent: CANCEL_PRINT. Not sent: the print start: the printer is still")
    printer.script("CANCEL_PRINT")
    assert _sent(printer) == ["CANCEL_PRINT", "CANCEL_PRINT"]
    assert printer.klippy._waiting_scripts == {key: full}
    assert printer.guard.processed == []


def test_refused_start_gives_its_slot_back(printer: _Printer) -> None:
    with pytest.raises(ServerError):
        printer.script("M23 bad.gcode")
    assert printer.klippy._waiting_scripts == {}


def test_stop_line() -> None:
    assert klippy_connection.is_stop_line("N3 cancel_print*9")
    assert not klippy_connection.is_stop_line("; CANCEL_PRINT")
    assert not klippy_connection.is_stop_line("M104 S200")


@pytest.mark.parametrize("line", [
    "M23\t 3DBenchy.gcode",
    "N5 M23\t 3D.gcode",
    "M23\x0b 9.gcode",
    "M23\xa0 9.gcode",
])
def test_m23_before_any_whitespace(line: str) -> None:
    assert printed_files(line) == [line.split()[-1]]


@pytest.mark.parametrize("space", ["\t", "\x0b", "\xa0", "\t "])
def test_sdcard_print_file_before_any_whitespace(space: str) -> None:
    line = f"SDCARD_PRINT_FILE{space}FILENAME=a.gcode"
    assert printed_files(line) == ["a.gcode"]


def test_an_ending_klipper_skips_checks_the_file_it_opens(
    printer: _Printer, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "X.GCODE").write_bytes(b"; marked\n")
    # Stands for x.gcode: not every file system holds both names
    monkeypatch.setattr(gcode_preprocessor, "_other_case",
                        lambda root, name: [str(tmp_path / "bad.gcode")])
    with pytest.raises(ServerError):
        printer.script("SDCARD_PRINT_FILE FILENAME=X.GCODE")
    assert printer.klippy.sent == []
    assert printer.guard.processed == ["bad.gcode"]


def test_other_case_keeps_only_endings_klipper_knows(
    tmp_path: pathlib.Path
) -> None:
    (tmp_path / "X.GCODE").write_bytes(b"G28\n")
    assert gcode_preprocessor._other_case(str(tmp_path), "x.gcode") == []


def test_stop_recognition() -> None:
    for line in ("M112", "M 112", "M1 12", "N3M112", "CANCEL_PRINT 1", "M84 E",
                 "N2 M104 S0*12", "M104 S200 S0", "M140 S0", "M112.1",
                 'SET_HEATER_TEMPERATURE HEATER=extruder TARGET="0"'):
        assert klippy_connection.is_stop_line(line), ascii(line)
    for line in ("M1120", "1 M112", "CANCEL_PRINT1", "M104 S0 S200",
                 "M104 S200", "M 104 S0", "M23 a.gcode", "M23M112",
                 "SDCARD_PRINT_FILE FILENAME=M112", "G28"):
        assert not klippy_connection.is_stop_line(line), ascii(line)


# What Klipper's own parser answers for each line: klippy/gcode.py of
# Muon3D_Klipper at 43f502c7, run once over these lines.  (line, command,
# params or None where it was not asked or was refused, rawparams)
KLIPPER_ROWS = [
    ('SDCARD_PRINT_FILE FILENAME=a.gcode',
     'SDCARD_PRINT_FILE', {'FILENAME': 'a.gcode'},
     'FILENAME=a.gcode'),
    ('sdcard_print_file filename=a.gcode',
     'SDCARD_PRINT_FILE', {'FILENAME': 'a.gcode'},
     'filename=a.gcode'),
    ('Sdcard_Print_File FileName=A.gcode',
     'SDCARD_PRINT_FILE', {'FILENAME': 'A.gcode'},
     'FileName=A.gcode'),
    ('  SDCARD_PRINT_FILE FILENAME=a.gcode  ',
     'SDCARD_PRINT_FILE', {'FILENAME': 'a.gcode'},
     'FILENAME=a.gcode'),
    ('SDCARD_PRINT_FILE\tFILENAME=a.gcode',
     'SDCARD_PRINT_FILE', {'FILENAME': 'a.gcode'},
     'FILENAME=a.gcode'),
    ('SDCARD_PRINT_FILE\x0bFILENAME=a.gcode',
     'SDCARD_PRINT_FILE', {'FILENAME': 'a.gcode'},
     'FILENAME=a.gcode'),
    ('SDCARD_PRINT_FILE\xa0FILENAME=a.gcode',
     'SDCARD_PRINT_FILE', {'FILENAME': 'a.gcode'},
     'FILENAME=a.gcode'),
    ('SDCARD_PRINT_FILEFILENAME=a.gcode',
     'SDCARD_PRINT_FILEFILENAME=', None,
     'a.gcode'),
    ('SDCARD_PRINT_FILE FILENAME = a.gcode',
     'SDCARD_PRINT_FILE', None,
     'FILENAME = a.gcode'),
    ('SDCARD_PRINT_FILE FILENAME="two words.gcode"',
     'SDCARD_PRINT_FILE', {'FILENAME': 'two words.gcode'},
     'FILENAME="two words.gcode"'),
    ("SDCARD_PRINT_FILE FILENAME='a;b.gcode'",
     'SDCARD_PRINT_FILE', {'FILENAME': 'a;b.gcode'},
     "FILENAME='a;b.gcode'"),
    ('SDCARD_PRINT_FILE FILENAME="a#b.gcode"',
     'SDCARD_PRINT_FILE', {'FILENAME': 'a#b.gcode'},
     'FILENAME="a#b.gcode"'),
    ('SDCARD_PRINT_FILE FILENAME=a.gcode ; comment',
     'SDCARD_PRINT_FILE', {'FILENAME': 'a.gcode'},
     'FILENAME=a.gcode ; comment'),
    ('SDCARD_PRINT_FILE FILENAME=a.gcode # comment',
     'SDCARD_PRINT_FILE', {'FILENAME': 'a.gcode'},
     'FILENAME=a.gcode # comment'),
    ('SDCARD_PRINT_FILE FILENAME=a.gcode FILENAME=b.gcode',
     'SDCARD_PRINT_FILE', {'FILENAME': 'b.gcode'},
     'FILENAME=a.gcode FILENAME=b.gcode'),
    ('SDCARD_PRINT_FILE X=1 FILENAME=a.gcode',
     'SDCARD_PRINT_FILE', {'X': '1', 'FILENAME': 'a.gcode'},
     'X=1 FILENAME=a.gcode'),
    ('SDCARD_PRINT_FILE FILENAME=a.gcode*71',
     'SDCARD_PRINT_FILE', {'FILENAME': 'a.gcode*71'},
     'FILENAME=a.gcode*71'),
    ('N5 SDCARD_PRINT_FILE FILENAME=a.gcode*71',
     'SDCARD_PRINT_FILE', {'FILENAME': 'a.gcode'},
     'FILENAME=a.gcode'),
    ('N5SDCARD_PRINT_FILE FILENAME=a.gcode',
     'SDCARD_PRINT_FILE', {'FILENAME': 'a.gcode'},
     'FILENAME=a.gcode'),
    ('n5 sdcard_print_file FILENAME=a.gcode',
     'SDCARD_PRINT_FILE', {'FILENAME': 'a.gcode'},
     'FILENAME=a.gcode'),
    ('SDCARD_PRINT_FILE FILENAME="a.gcode',
     'SDCARD_PRINT_FILE', None,
     'FILENAME="a.gcode'),
    ('SDCARD_PRINT_FILE FILENAME=a.gcode\r',
     'SDCARD_PRINT_FILE', {'FILENAME': 'a.gcode'},
     'FILENAME=a.gcode'),
    ('1 SDCARD_PRINT_FILE FILENAME=a.gcode',
     '1 SDCARD_PRINT_FILE', None,
     'FILENAME=a.gcode'),
    ('; SDCARD_PRINT_FILE FILENAME=a.gcode',
     '', None,
     '; SDCARD_PRINT_FILE FILENAME=a.gcode'),
    ('M117 SDCARD_PRINT_FILE FILENAME=a.gcode',
     'M117',
     {'M': '117', 'SDCARD_PRINT_FILE': '', 'FILENAME': '=', 'A': '.', 'GCODE': ''},
     'SDCARD_PRINT_FILE FILENAME=a.gcode'),
    ('M23 a.gcode',
     'M23', {'M': '23', 'A': '.', 'GCODE': ''},
     'a.gcode'),
    ('m23 a.gcode',
     'M23', {'M': '23', 'A': '.', 'GCODE': ''},
     'a.gcode'),
    ('M23 /sub/a.gcode',
     'M23', {'M': '23 /', 'SUB': '/', 'A': '.', 'GCODE': ''},
     '/sub/a.gcode'),
    ('M23 two words.gcode',
     'M23', {'M': '23', 'TWO': '', 'WORDS': '.', 'GCODE': ''},
     'two words.gcode'),
    ('M23a.gcode',
     'M23', {'M': '23', 'A': '.', 'GCODE': ''},
     'a.gcode'),
    ('M23file.gcode',
     'M23', {'M': '23', 'FILE': '.', 'GCODE': ''},
     'file.gcode'),
    ('M23\ta.gcode',
     'M23', {'M': '23', 'A': '.', 'GCODE': ''},
     'a.gcode'),
    ('M23\t 3DBenchy.gcode',
     'M23', {'M': '23\t 3', 'DBENCHY': '.', 'GCODE': ''},
     ' 3DBenchy.gcode'),
    ('M23\t9.gcode',
     'M23\t9.', None,
     'gcode'),
    ('M23 9.gcode',
     'M23', {'M': '23 9.', 'GCODE': ''},
     '9.gcode'),
    ('M23\x0b 9.gcode',
     'M23', {'M': '23\x0b 9.', 'GCODE': ''},
     ' 9.gcode'),
    ('M23\xa0 9.gcode',
     'M23', {'M': '23\xa0 9.', 'GCODE': ''},
     ' 9.gcode'),
    ('M23\x0ba.gcode',
     'M23', {'M': '23', 'A': '.', 'GCODE': ''},
     'a.gcode'),
    ('M23  a.gcode',
     'M23', {'M': '23', 'A': '.', 'GCODE': ''},
     ' a.gcode'),
    ('N5 M23 a.gcode',
     'M23', {'N': '5', 'M': '23', 'A': '.', 'GCODE': ''},
     'a.gcode'),
    ('N5M23 a.gcode',
     'M23', {'N': '5', 'M': '23', 'A': '.', 'GCODE': ''},
     'a.gcode'),
    ('N5 M23\t 3D.gcode',
     'M23', {'N': '5', 'M': '23\t 3', 'D': '.', 'GCODE': ''},
     ' 3D.gcode'),
    ('N5 M23 a.gcode*71',
     'M23', {'N': '5', 'M': '23', 'A': '.', 'GCODE': '', '*': '71'},
     'a.gcode'),
    ('M23 a.gcode*71',
     'M23', {'M': '23', 'A': '.', 'GCODE': '', '*': '71'},
     'a.gcode*71'),
    ('M23 a.gcode ; comment',
     'M23', {'M': '23', 'A': '.', 'GCODE': ''},
     'a.gcode ; comment'),
    ('M23 a.gcode\r',
     'M23', {'M': '23', 'A': '.', 'GCODE': ''},
     'a.gcode'),
    ('M 23 a.gcode',
     'M 23', None,
     'a.gcode'),
    ('1 M23 a.gcode',
     '1 M23', None,
     'a.gcode'),
    ('M023 a.gcode',
     'M023', None,
     'a.gcode'),
    ('M231 a.gcode',
     'M231', None,
     'a.gcode'),
    ('M24',
     'M24', {'M': '24'},
     ''),
    ('M112',
     'M112', {'M': '112'},
     ''),
    ('m112',
     'M112', {'M': '112'},
     ''),
    ('M112*33',
     'M112', {'M': '112', '*': '33'},
     '*33'),
    ('N3 M112*33',
     'M112', {'N': '3', 'M': '112', '*': '33'},
     ''),
    ('N3M112',
     'M112', {'N': '3', 'M': '112'},
     ''),
    ('M112 X1',
     'M112', {'M': '112', 'X': '1'},
     'X1'),
    ('M112X',
     'M112', {'M': '112', 'X': ''},
     'X'),
    ('M 112',
     'M 112', None,
     ''),
    ('M1 12',
     'M1 12', None,
     ''),
    ('M1120',
     'M1120', None,
     ''),
    ('M112.1',
     'M112.1', None,
     ''),
    ('1 M112',
     '1 M112', None,
     ''),
    ('CANCEL_PRINT',
     'CANCEL_PRINT', {},
     ''),
    ('cancel_print',
     'CANCEL_PRINT', {},
     ''),
    ('N7 CANCEL_PRINT*9',
     'CANCEL_PRINT', {},
     ''),
    ('CANCEL_PRINT*9',
     'CANCEL_PRINT', None,
     '*9'),
    ('CANCEL_PRINT\tX=1',
     'CANCEL_PRINT', {'X': '1'},
     'X=1'),
    ('CANCEL_PRINT # why',
     'CANCEL_PRINT #', None,
     'why'),
    ('CANCEL_PRINT 1',
     'CANCEL_PRINT 1', None,
     ''),
    ('CANCEL_PRINT1',
     'CANCEL_PRINT1', None,
     ''),
    ('M84',
     'M84', {'M': '84'},
     ''),
    ('M84 E',
     'M84', {'M': '84', 'E': ''},
     'E'),
    ('M104',
     'M104', {'M': '104'},
     ''),
    ('M104 S0',
     'M104', {'M': '104', 'S': '0'},
     'S0'),
    ('M104S0',
     'M104', {'M': '104', 'S': '0'},
     'S0'),
    ('M104 S0.0 T0',
     'M104', {'M': '104', 'S': '0.0', 'T': '0'},
     'S0.0 T0'),
    ('M104 S0*12',
     'M104', {'M': '104', 'S': '0', '*': '12'},
     'S0*12'),
    ('N2 M104 S0*12',
     'M104', {'N': '2', 'M': '104', 'S': '0', '*': '12'},
     'S0'),
    ('M104 S0 S200',
     'M104', {'M': '104', 'S': '200'},
     'S0 S200'),
    ('M104 S200 S0',
     'M104', {'M': '104', 'S': '0'},
     'S200 S0'),
    ('M104 S0 ; S200',
     'M104', {'M': '104', 'S': '0'},
     'S0 ; S200'),
    ('M104 S0 #S200',
     'M104', {'M': '104', 'S': '200'},
     'S0 #S200'),
    ('M104 S200',
     'M104', {'M': '104', 'S': '200'},
     'S200'),
    ('M140 S0',
     'M140', {'M': '140', 'S': '0'},
     'S0'),
    ('M140 s0',
     'M140', {'M': '140', 'S': '0'},
     's0'),
    ('M 104 S0',
     'M 104', None,
     'S0'),
    ('SET_HEATER_TEMPERATURE HEATER=extruder',
     'SET_HEATER_TEMPERATURE', {'HEATER': 'extruder'},
     'HEATER=extruder'),
    ('SET_HEATER_TEMPERATURE HEATER=extruder TARGET=0',
     'SET_HEATER_TEMPERATURE', {'HEATER': 'extruder', 'TARGET': '0'},
     'HEATER=extruder TARGET=0'),
    ('set_heater_temperature heater=extruder target=0.0',
     'SET_HEATER_TEMPERATURE', {'HEATER': 'extruder', 'TARGET': '0.0'},
     'heater=extruder target=0.0'),
    ('SET_HEATER_TEMPERATURE HEATER=extruder TARGET="0"',
     'SET_HEATER_TEMPERATURE', {'HEATER': 'extruder', 'TARGET': '0'},
     'HEATER=extruder TARGET="0"'),
    ('SET_HEATER_TEMPERATURE HEATER=extruder TARGET=0 TARGET=200',
     'SET_HEATER_TEMPERATURE', {'HEATER': 'extruder', 'TARGET': '200'},
     'HEATER=extruder TARGET=0 TARGET=200'),
    ('TURN_OFF_HEATERS',
     'TURN_OFF_HEATERS', {},
     ''),
    ('G28',
     'G28', {'G': '28'},
     ''),
]


@pytest.mark.parametrize("line, command, params, raw", KLIPPER_ROWS)
def test_line_is_read_as_klipper_reads_it(
    line: str, command: str, params: Optional[Dict[str, str]], raw: str
) -> None:
    answer = klipper_line(line)
    assert (answer[0], answer[2]) == (command, raw)
    if params is not None:
        assert answer[1] == params


@pytest.mark.parametrize("script, stops, rest", [
    ("SDCARD_PRINT_FILE FILENAME=good.gcode\nCANCEL_PRINT", "CANCEL_PRINT",
     "SDCARD_PRINT_FILE FILENAME=good.gcode\nCANCEL_PRINT"),
    ("SDCARD_PRINT_FILE FILENAME=good.gcode\nTURN_OFF_HEATERS",
     "TURN_OFF_HEATERS",
     "SDCARD_PRINT_FILE FILENAME=good.gcode\nTURN_OFF_HEATERS"),
    ("G28\nCANCEL_PRINT\nM23 good.gcode\nM24\nM84", "CANCEL_PRINT\nM84",
     "G28\nM23 good.gcode\nM24\nM84"),
])
def test_a_stop_after_the_start_still_acts_after_it(
    printer: _Printer, script: str, stops: str, rest: str
) -> None:
    printer.script(script)
    assert _sent(printer) == [stops, rest]


def test_no_print_is_left_running(printer: _Printer) -> None:
    printer.script("SDCARD_PRINT_FILE FILENAME=good.gcode\nCANCEL_PRINT")
    printing = False
    for line in "\n".join(_sent(printer)).split("\n"):
        command = klipper_line(line)[0]
        if command in ("SDCARD_PRINT_FILE", "CANCEL_PRINT"):
            printing = command == "SDCARD_PRINT_FILE"
    assert not printing


@pytest.mark.parametrize("name, opened", [
    ("A.TXT", "a.txt"), ("a.txt", "a.txt"), ("/B.GCODE", "B.GCODE"),
    ("sub/c.gcode", None), (".hidden.gcode", None), ("missing.gcode", None),
])
def test_m23_checks_the_file_m23_opens(
    printer: _Printer, tmp_path: pathlib.Path, name: str, opened: Optional[str]
) -> None:
    (tmp_path / "sub").mkdir()
    for path in ("a.txt", "B.GCODE", "sub/c.gcode", ".hidden.gcode"):
        (tmp_path / path).write_bytes(b"G28\n")
    printer.script(f"M23 {name}")
    assert printer.guard.processed == ([opened] if opened else [])


@pytest.mark.parametrize("script, starts", [
    ("N5M24", True), ("m24", True), ("M107\nresume", True),
    ("N2 PRINT_START BED=60", True), ("M117 RESUME", False), ("M240", False),
    ("; M24", False),
])
def test_starts_print(script: str, starts: bool) -> None:
    assert klippy_connection.starts_print(script) is starts


@pytest.mark.parametrize("stop", ["RESTART", "FIRMWARE_RESTART", "restart"])
@pytest.mark.parametrize("script", [
    "{}\nSDCARD_PRINT_FILE FILENAME=good.gcode",
    "M23 good.gcode\nM24\n{}",
])
def test_no_start_is_sent_with_a_restart(
    printer: _Printer, script: str, stop: str
) -> None:
    with pytest.raises(ServerError) as exc:
        printer.script(script.format(stop))
    assert str(exc.value) == (
        f"Sent: {stop}. Not sent: the print start: the printer was restarted")
    assert _sent(printer) == [stop]
    assert printer.guard.processed == []
