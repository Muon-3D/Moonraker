import asyncio
import gc
import socket
import weakref
from contextlib import asynccontextmanager
from unittest.mock import Mock

import pytest

from moonraker.common import WebRequest
from moonraker.components import klippy_connection as kc
from moonraker.eventloop import EventLoop
from moonraker.utils import ServerError
from moonraker.utils import json_wrapper as jsonw


class FakeKlippy:
    """A socket peer that answers only when a test explicitly replies."""

    def __init__(self, reader, writer):
        self.reader = reader
        self.writer = writer

    async def receive(self, count=1):
        return [
            jsonw.loads((await asyncio.wait_for(self.reader.readuntil(b"\x03"), 2))[:-1])
            for _ in range(count)
        ]

    async def reply(self, request, result):
        self.writer.write(jsonw.dumps({"id": request["id"], "result": result}) + b"\x03")
        await self.writer.drain()


@asynccontextmanager
async def connect(limits=None):
    event_loop = EventLoop()
    events = []

    def send_event(*args):
        events.append(args)
        future = event_loop.create_future()
        future.set_result(None)
        return future

    server = Mock(get_event_loop=lambda: event_loop, is_running=lambda: False,
                  send_event=send_event)
    config = Mock(get_server=lambda: server, getpath=lambda _, default: default,
                  getboolean=lambda _, default: default if limits is None else limits)
    client_sock, peer_sock = socket.socketpair()
    reader, writer = await asyncio.open_connection(sock=client_sock)
    peer_reader, peer_writer = await asyncio.open_connection(sock=peer_sock)
    connection = kc.KlippyConnection(config)
    connection.writer = writer
    reader_task = event_loop.create_task(connection._read_stream(reader))
    try:
        yield connection, FakeKlippy(peer_reader, peer_writer), events
    finally:
        await connection.close()
        peer_writer.close()
        await peer_writer.wait_closed()
        await reader_task


def call(connection, method, args=None):
    return asyncio.create_task(connection.request(WebRequest(method, args or {})))


@pytest.mark.asyncio
async def test_ten_thousand_calls_stay_bounded_and_recover(monkeypatch):
    live_requests = weakref.WeakSet()

    class TrackedRequest(kc.KlippyRequest):
        def __init__(self, *args):
            super().__init__(*args)
            live_requests.add(self)

    monkeypatch.setattr(kc, "KlippyRequest", TrackedRequest)
    monkeypatch.setattr(kc, "READ_REQUEST_TIMEOUT", .15)
    async with connect(limits=True) as (connection, klippy, _):
        async def expect_error(method, args):
            try:
                await connection.request(WebRequest(method, args))
            except ServerError as error:
                return error.status_code, str(error)
            pytest.fail("The stalled socket unexpectedly returned a result")

        for wave in range(20):
            calls = []
            for i in range(250):
                calls.append(asyncio.create_task(expect_error("info", {})))
                calls.append(asyncio.create_task(expect_error("objects/query", {
                    "objects": {f"object_{wave}_{i}": None}
                })))
            await asyncio.sleep(0)
            assert len(connection.pending_requests) == kc.MAX_PENDING_READS
            assert connection.read_waiters == kc.MAX_READ_WAITERS
            assert len(live_requests) == kc.MAX_PENDING_READS
            sent = await klippy.receive(kc.MAX_PENDING_READS)
            old_info, = [request for request in sent if request["method"] == "info"]

            results = await asyncio.gather(*calls)
            assert sum(status == 504 for status, _ in results) == kc.MAX_READ_WAITERS
            assert all(status == 503 or (status == 504 and "timed out" in message)
                       for status, message in results)
            assert not connection.pending_requests
            assert not connection.pending_reads
            assert connection.read_waiters == 0
            gc.collect()
            assert not live_requests

        fresh = call(connection, "info")
        new_info, = await klippy.receive()
        assert new_info["id"] != old_info["id"]
        await klippy.reply(old_info, {"state": "stale"})
        await klippy.reply(new_info, {"state": "ready"})
        assert await fresh == {"state": "ready"}


@pytest.mark.asyncio
async def test_query_matching_cancellation_and_response_isolation():
    async with connect(limits=True) as (connection, klippy, _):
        query = {"objects": {"toolhead": ["position"], "webhooks": None}}
        reordered = {"objects": {"webhooks": None, "toolhead": ["position"]}}
        other = {"objects": {"toolhead": ["homed_axes"]}}
        first = call(connection, "objects/query", query)
        same = call(connection, "objects/query", reordered)
        cancelled = call(connection, "objects/query", query)
        distinct = call(connection, "objects/query", other)
        sent_first, sent_other = await klippy.receive(2)
        assert sent_first["params"] == query
        assert sent_other["params"] == other
        assert connection.read_waiters == 4
        cancelled.cancel()
        with pytest.raises(asyncio.CancelledError):
            await cancelled

        position = {"status": {"toolhead": {"position": [1, 2, 3]}}}
        await klippy.reply(sent_first, position)
        await klippy.reply(sent_other, {"status": {"toolhead": {"homed_axes": "xyz"}}})
        first_result, same_result, distinct_result = await asyncio.gather(
            first, same, distinct
        )
        first_result["status"]["toolhead"]["position"].clear()
        assert same_result == position
        assert distinct_result == {"status": {"toolhead": {"homed_axes": "xyz"}}}
        assert not connection.pending_reads
        assert connection.read_waiters == 0


@pytest.mark.asyncio
async def test_total_cap_reserves_emergency_stop_and_preserves_gcode_wait(monkeypatch):
    monkeypatch.setattr(kc, "MAX_PENDING_REQUESTS", 5)
    monkeypatch.setattr(kc, "READ_REQUEST_TIMEOUT", .05)
    async with connect(limits=True) as (connection, klippy, events):
        first = call(connection, "gcode/script", {"script": "M115"})
        second = call(connection, "gcode/script", {"script": "M115"})
        identify = call(connection, "info", {"client_info": {"program": "test"}})
        query = call(connection, "info")
        await asyncio.sleep(0)
        with pytest.raises(ServerError, match="queue is full") as overflow:
            await connection.request(WebRequest("gcode/script", {"script": "M118"}))
        assert overflow.value.status_code == 503
        stop = call(connection, "emergency_stop")
        frames = await klippy.receive(5)
        assert len(connection.pending_requests) == kc.MAX_PENDING_REQUESTS
        assert len({frame["id"] for frame in frames}) == 5
        assert [frame["params"] for frame in frames if frame["method"] == "gcode/script"] == [
            {"script": "M115"}, {"script": "M115"}
        ]
        assert events == [("klippy_connection:gcode_received", "M115")] * 2
        with pytest.raises(ServerError, match="timed out") as timed_out:
            await query
        assert timed_out.value.status_code == 504
        assert not first.done() and not second.done() and not identify.done()

        for frame in frames:
            await klippy.reply(frame, {"id": frame["id"]})
        replies = await asyncio.gather(first, second, identify, stop)
        assert [reply["id"] for reply in replies] == [
            frame["id"] for frame in frames if frame["params"] or frame["method"] != "info"
        ]
        assert not connection.pending_requests


@pytest.mark.asyncio
async def test_read_expiry_cleans_queued_writes_under_backpressure(monkeypatch):
    monkeypatch.setattr(kc, "READ_REQUEST_TIMEOUT", .05)
    async with connect(limits=True) as (connection, klippy, _):
        unblock_writes = asyncio.Event()
        monkeypatch.setattr(connection.writer, "drain", unblock_writes.wait)
        try:
            for batch in range(10):
                calls = [
                    call(connection, "objects/query", {"objects": {f"{batch}_{i}": None}})
                    for i in range(20)
                ]
                results = await asyncio.gather(*calls, return_exceptions=True)
                assert all(
                    isinstance(error, ServerError) and error.status_code == 504
                    for error in results
                )
                assert not connection.pending_requests
                # One reader and one writer survive. Expired queued writes are cancelled.
                assert len(connection.event_loop.bg_tasks) == 2
            first, = await klippy.receive()
        finally:
            unblock_writes.set()
        fresh = call(connection, "info")
        next_frame, = await klippy.receive()
        assert next_frame["method"] == "info"
        await klippy.reply(first, {"status": {}})
        await klippy.reply(next_frame, {"state": "ready"})
        assert await fresh == {"state": "ready"}


@pytest.mark.asyncio
async def test_disconnect_releases_pending_reads_and_commands():
    async with connect(limits=True) as (connection, klippy, _):
        read = call(connection, "info")
        joined = call(connection, "info")
        script = call(connection, "gcode/script", {"script": "M115"})
        await klippy.receive(2)
        await connection.close()
        results = await asyncio.gather(read, joined, script, return_exceptions=True)
        assert all(isinstance(error, ServerError) and error.status_code == 503
                   and str(error) == "Klippy Disconnected" for error in results)
        assert not connection.pending_requests
        assert not connection.pending_reads
        assert connection.read_waiters == 0


@pytest.mark.asyncio
async def test_missing_option_keeps_independent_requests_and_existing_wait(monkeypatch):
    monkeypatch.setattr(kc, "READ_REQUEST_TIMEOUT", .01)
    monkeypatch.setattr(kc, "MAX_PENDING_REQUESTS", 1)
    async with connect() as (connection, klippy, _):
        first = call(connection, "info")
        second = call(connection, "info")
        frames = await klippy.receive(2)
        await asyncio.sleep(.03)
        assert not first.done() and not second.done()
        assert len(connection.pending_requests) == 2
        for frame in frames:
            await klippy.reply(frame, {"state": "ready"})
        assert await asyncio.gather(first, second) == [{"state": "ready"}] * 2
