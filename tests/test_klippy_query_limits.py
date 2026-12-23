"""Queries waiting on a Klippy that does not answer are bounded (KAN-2304).

A Klippy that is connected but frozen keeps every request without a timeout.
Clients go on polling, so they pile up for as long as it stays frozen.

Plain pytest, no event-loop plugin: each test drives its own loop.
"""
from __future__ import annotations
import asyncio
import logging

import pytest

from moonraker.components import klippy_connection as kc
from moonraker.utils import ServerError

# Written out, not imported, so dropping one fails a test.
QUERIES = ["gcode/help", "info", "objects/list", "objects/query"]


class _Loop:
    def register_callback(self, callback, *args):
        asyncio.ensure_future(callback(*args))


class _Server:
    def get_event_loop(self):
        return _Loop()

    def is_running(self):
        return False

    def send_event(self, *args):
        pass


class _Config:
    def get_server(self):
        return _Server()

    def getpath(self, name, default):
        return default


class _SilentKlippy:
    """A connected socket that takes every request and answers none."""

    def __init__(self):
        self.written = 0

    def write(self, data):
        self.written += 1

    async def drain(self):
        pass


class _Request:
    def __init__(self, endpoint):
        self.endpoint = endpoint

    def get_endpoint(self):
        return self.endpoint

    def get_args(self):
        return {}

    def get_str(self, key, default):
        return default

    def get_subscribable(self):
        return object()


@pytest.fixture(autouse=True)
def small_limits(monkeypatch):
    monkeypatch.setattr(kc, "QUERY_TIMEOUT", .1, raising=False)
    monkeypatch.setattr(kc, "SUBSCRIBE_TIMEOUT", .1, raising=False)
    monkeypatch.setattr(kc, "MAX_WAITING_QUERIES", 3, raising=False)


def hung_connection():
    conn = kc.KlippyConnection(_Config())
    conn.writer = _SilentKlippy()
    return conn


def start(conn, endpoint, count):
    return [asyncio.ensure_future(conn.request(_Request(endpoint)))
            for _ in range(count)]


@pytest.mark.parametrize("endpoint", QUERIES)
def test_a_query_gives_up_and_leaves_nothing_behind(endpoint):
    async def run():
        conn = hung_connection()
        done, waiting = await asyncio.wait(start(conn, endpoint, 2), timeout=2.)
        assert not waiting
        assert [t.exception().status_code for t in done] == [500, 500]
        assert conn.pending_requests == {}
        assert conn._waiting == {endpoint: 0}

    asyncio.run(run())


@pytest.mark.parametrize("endpoint", ["info", "objects/subscribe"])
def test_only_so_many_wait_at_once(endpoint, caplog):
    caplog.set_level(logging.INFO)

    async def run():
        conn = hung_connection()
        tasks = start(conn, endpoint, 10)
        results = await asyncio.wait_for(
            asyncio.gather(*tasks, return_exceptions=True), 2.)
        refused = [r for r in results
                   if isinstance(r, ServerError) and r.status_code == 503]
        assert len(refused) == 7
        assert conn.writer.written <= 3
        # The places are given back, so the next one is sent again.
        sent = conn.writer.written
        with pytest.raises(ServerError) as excinfo:
            await conn.request(_Request(endpoint))
        assert excinfo.value.status_code == 500
        assert conn.writer.written == sent + 1

    asyncio.run(run())
    refusals = [m for m in caplog.messages if "already waiting" in m]
    assert len(refusals) == 1, refusals


@pytest.mark.parametrize("endpoint", [
    "gcode/script", "emergency_stop", "pause_resume/pause",
    "pause_resume/cancel", "gcode/restart"])
def test_commands_are_neither_timed_out_nor_refused(endpoint):
    async def run():
        conn = hung_connection()
        tasks = start(conn, endpoint, 10)
        done, waiting = await asyncio.wait(tasks, timeout=.4)
        assert not done
        assert conn.writer.written == 10
        for task in waiting:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)

    asyncio.run(run())


def test_a_late_answer_is_dropped_quietly(caplog):
    caplog.set_level(logging.INFO)

    async def run():
        conn = hung_connection()
        task, = start(conn, "info", 1)
        await asyncio.sleep(0)
        req_id, = conn.pending_requests
        with pytest.raises(ServerError):
            await asyncio.wait_for(task, 2.)
        newer = kc.KlippyRequest("info", {})
        assert newer.id != req_id
        caplog.clear()
        conn._process_command({"id": req_id, "result": {"state": "ready"}})
        assert caplog.messages == []
        assert conn._abandoned == {}

    asyncio.run(run())
