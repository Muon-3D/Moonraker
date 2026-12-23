# MUON, KAN-203 -- the "Remote access" step (spec 02 §5.9). Work package MR-5.
#
# `local` finishes the step at once and `later` skips it; `cloud` runs the
# account link through the muon_link component (muon-link's POST /link/start).
# The orchestrator, not muon-link, issues the code, so `cloud` is refused with
# `no_internet` unless the network step measured internet true, and with
# `clock_unsynced` until the clock is synced.
#
# muon_link emits no change event, so while the cursor is `remote`, the mode
# is `cloud` and the step isn't done, this module polls muon_link.status()
# every two seconds and mirrors the LinkPhase into `steps.remote.link`
# unchanged. Codes never expire on their own: once the synced clock passes
# `expires_at`, start() is called again; a `failed` phase gets one retry;
# start() is never called during `offer`, which would silently drop the
# pending offer. `linked` finishes the step with the account; `unavailable`
# or a 503 leaves the step pending with `link_unavailable`; a second `failed`
# leaves `link_failed`.
#
# `POST /server/muon/setup/remote/cancel` stops the renewal, forwards
# /link/cancel and clears mode and link. It is a no-op once the printer is
# linked, and it goes through the same Level 1 protection check as
# network/cancel rather than write(): at Level 1 the LAN may not cancel a
# link the panel started.
#
# `capabilities.cloud_link` follows GET /server/muon/link: a reachable
# muon-link whose phase isn't `unavailable`. It is false when muon_link is
# missing, when muon-link doesn't answer (503), and when no orchestrator is
# configured.

from __future__ import annotations

import asyncio
import copy
import logging
import time
from typing import TYPE_CHECKING, Any, Dict, Optional

from . import caller, holder, model

if TYPE_CHECKING:
    from . import MuonSetup, WriteContext
    from ...common import WebRequest

#: How often the link phase is polled while the step waits (02 §5.9).
POLL_SECONDS = 2.0
#: The phases muon-link answers a refused start with (its STANDING_PHASES).
STANDING = ("offer", "linked")


def register(setup: MuonSetup) -> None:
    setup.register_endpoint(
        "/server/muon/setup/remote", ["POST"],
        lambda webreq: handle_remote(setup, webreq))
    setup.live_refreshers.append(lambda: refresh(setup))


def _link(setup: MuonSetup) -> Any:
    return setup.server.lookup_component("muon_link", None)


# --------------------------------------------------------------------------
# capabilities.cloud_link + the poller's lifetime
# --------------------------------------------------------------------------

async def refresh(setup: MuonSetup) -> None:
    """The live_refreshers entry: cloud_link follows GET /server/muon/link,
    and a stored cloud step that outlived a reboot gets its poller back."""
    link = _link(setup)
    capable = False
    if link is not None:
        try:
            status = await link.call("GET", "/link")
        except Exception:
            pass
        else:
            capable = (isinstance(status, dict)
                       and status.get("phase") != "unavailable")
            if isinstance(status, dict) and status.get("phase") == "linked":
                # Linking takes a press at the printer (LINK-3).
                await setup.note_press()
    setup._live["capabilities"]["cloud_link"] = capable
    if _waiting(setup):
        _ensure_poller(setup)


def _waiting(setup: MuonSetup, generation: Optional[int] = None) -> bool:
    """Whether the step is waiting on the link: the poller's whole life."""
    doc = setup.doc
    if doc is None or setup._closed or (
        generation is not None and generation != setup._remote_generation
    ):
        return False
    step = doc["steps"]["remote"]
    return ((doc["cursor"] == "remote" or doc["state"] == "complete")
            and step.get("mode") == "cloud"
            and step["status"] == "pending" and step.get("error") is None)


def _ensure_poller(setup: MuonSetup) -> None:
    task = getattr(setup, "_remote_poll_task", None)
    if task is not None and not task.done():
        return
    setup._remote_poll_task = setup._spawn(_poll(setup, setup._remote_generation))


def _next_attempt(setup: MuonSetup) -> Optional[asyncio.Task]:
    setup._remote_generation += 1
    task = setup._remote_poll_task
    setup._remote_poll_task = None
    if task is not None and not task.done():
        task.cancel()
    return task


# --------------------------------------------------------------------------
# POST /server/muon/setup/remote {rev, mode}
# --------------------------------------------------------------------------

async def handle_remote(
    setup: MuonSetup, webreq: WebRequest
) -> Dict[str, Any]:
    async def handler(ctx: WriteContext) -> Optional[Dict[str, Any]]:
        doc = ctx.doc
        refusal = setup.holder.refusal(ctx.device, link=True)
        if refusal is not None:
            return refusal
        if doc["state"] != "complete" and not model.reachable(doc, "remote"):
            return model.error("invalid_step", "the remote step is not open")
        step = doc["steps"]["remote"]
        mode = ctx.args.get("mode")
        if mode in ("local", "later"):
            _next_attempt(setup)
            if step.get("mode") == "cloud" and step["status"] != "done":
                link = _link(setup)
                if link is not None:
                    try:
                        await link.cancel()
                    except Exception:
                        return model.error(
                            "link_unavailable", "muon-link could not cancel")
                step["link"] = None
            step.update(mode=mode, error=None,
                        status="done" if mode == "local" else "skipped")
            if doc["state"] != "complete":
                setup.advance()
            return None
        if mode != "cloud":
            return model.error(
                "invalid_mode", "'mode' must be local, cloud or later",
                field="mode")
        # 02 §5.9 step 7: the orchestrator makes the code, so the network
        # must have measured internet and the clock must be synced.
        if doc["steps"]["network"].get("internet") is not True:
            return model.error(
                "no_internet", "cloud linking needs the internet")
        if setup._live["clock"].get("synced") is not True:
            return model.error(
                "clock_unsynced", "cloud linking needs a synced clock")
        _next_attempt(setup)
        step.update(mode="cloud", status="pending", link=None, error=None)
        link = _link(setup)
        if link is None:
            step["error"] = model.error(
                "link_unavailable", "muon-link is not configured")
            return None
        try:
            status = await link.start()
        except Exception:
            step["error"] = model.error(
                "link_unavailable", "muon-link is not answering")
            return None
        if isinstance(status, dict) and status.get("phase") == "linked":
            step.update(link=copy.deepcopy(status), status="done",
                        account=status.get("account"), error=None)
            holder.settle(doc)
            if doc["state"] != "complete":
                setup.advance()
            return None
        if isinstance(status, dict) and status.get("phase") == "unavailable":
            step.update(link=copy.deepcopy(status))
            step["error"] = model.error(
                "link_unavailable", "no link orchestrator is configured")
            return None
        step["link"] = copy.deepcopy(status)
        _ensure_poller(setup)
        return None
    # remote is writable after `complete` (01 §3).
    return await setup.write(webreq, handler, after_complete=True)


# --------------------------------------------------------------------------
# POST /server/muon/setup/remote/cancel {}  (registered in __init__)
# --------------------------------------------------------------------------

async def handle_cancel(
    setup: MuonSetup, webreq: WebRequest
) -> Dict[str, Any]:
    from . import STARTUP_WAIT
    kind = setup.begin(webreq)
    if not await setup.wait_resolved(STARTUP_WAIT) or setup.doc is None:
        return setup.envelope(model.error(
            "aux_unavailable", "setup state is not ready yet"))
    async with setup._reset_lock:
        # The same Level 1 check network/cancel makes (02 §3): at Level 1 the
        # LAN may not decline a link the panel started.
        caller.refuse_if_protected(kind, setup.doc["state"])
        refusal = setup.other_device_error(webreq, link=True)
        if refusal is not None:
            return setup.envelope(refusal)
        doc = setup.doc
        step = doc["steps"]["remote"]
        if step["status"] == "done":
            return setup.envelope()  # no-op once linked (02 §5.9)
        task = _next_attempt(setup)
        generation = setup._remote_generation
        if task is not None and not task.done():
            task.cancel()
            try:
                await asyncio.wait_for(asyncio.shield(task), 5.)
            except (asyncio.CancelledError, asyncio.TimeoutError, Exception):
                pass
        link = _link(setup)
        if link is not None:
            try:
                await link.cancel()
            except Exception as exc:
                logging.info("muon_setup: muon-link cancel failed: %s", exc)
        async with setup._lock:
            if setup.doc is not None and generation == setup._remote_generation:
                setup.doc["steps"]["remote"].update(
                    mode=None, link=None, error=None)
                await setup._commit()
        return setup.envelope()


async def stop_pending(setup: MuonSetup) -> None:
    """Drop a link nobody has confirmed (KAN-13115: the device that asked
    for it was turned away). A finished link stays."""
    doc = setup.doc
    if doc is None or doc["steps"]["remote"]["status"] == "done":
        return
    _next_attempt(setup)
    link = _link(setup)
    if link is None:
        return
    try:
        status = await link.status()
        if status.get("phase") in ("connecting", "code", "offer"):
            await link.cancel()
    except Exception as exc:
        logging.info("muon_setup: the pending link was not stopped: %s", exc)


# --------------------------------------------------------------------------
# The two-second poll
# --------------------------------------------------------------------------

async def _poll(setup: MuonSetup, generation: int) -> None:
    retried = False
    while _waiting(setup, generation):
        await asyncio.sleep(POLL_SECONDS)
        if not _waiting(setup, generation):
            return
        link = _link(setup)
        if link is None:
            await _fail(setup, "link_unavailable",
                        "muon-link is not configured", generation=generation)
            return
        try:
            status = await link.status()
        except Exception:
            await _fail(setup, "link_unavailable",
                        "muon-link is not answering", generation=generation)
            return
        if not _waiting(setup, generation):
            return
        if not isinstance(status, dict):
            continue
        phase = status.get("phase")
        if phase == "unavailable":
            await _mirror(setup, status, generation)
            await _fail(setup, "link_unavailable",
                        "no link orchestrator is configured", generation=generation)
            return
        if phase == "linked":
            await _linked(setup, status, generation)
            return
        if phase == "failed" and not retried:
            # One retry on a failed ceremony (02 §5.9 step 3).
            retried = True
            await _mirror(setup, status, generation)
            if not _waiting(setup, generation):
                return
            try:
                status = await link.start()
            except Exception:
                await _fail(setup, "link_failed",
                            "muon-link is not answering",
                            detail={"message": "the retry could not start"},
                            generation=generation)
                return
            if isinstance(status, dict) and status.get("phase") == "linked":
                await _linked(setup, status, generation)
                return
            await _mirror(setup, status, generation)
            continue
        if phase == "failed":
            await _mirror(setup, status, generation)
            await _fail(setup, "link_failed", "the account link failed",
                        detail={"message": status.get("message")},
                        generation=generation)
            return
        if phase == "code" and _code_expired(setup, status):
            # The code is past its life; ask for another (02 §5.9 step 3).
            # Never during `offer`: starting then drops the pending offer.
            try:
                renewed = await link.start()
            except Exception:
                renewed = None
            if isinstance(renewed, dict) and renewed.get("phase") == "linked":
                await _linked(setup, renewed, generation)
                return
            if isinstance(renewed, dict):
                await _mirror(setup, renewed, generation)
            continue
        await _mirror(setup, status, generation)


def _code_expired(setup: MuonSetup, status: Dict[str, Any]) -> bool:
    expires = status.get("expires_at")
    if not isinstance(expires, int) or isinstance(expires, bool):
        return False
    if setup._live["clock"].get("synced") is not True:
        return False  # an unsynced clock cannot judge an expiry
    return time.time() > expires


async def _mirror(setup: MuonSetup, status: Dict[str, Any], generation: int) -> None:
    """Copy the phase object into remote.link unchanged; rev bumps only when
    it changed (it's stored state, 02 §5.9 step 2)."""
    async with setup._lock:
        doc = setup.doc
        if not _waiting(setup, generation) or doc is None or (
            doc["steps"]["remote"].get("link") == status
        ):
            return
        doc["steps"]["remote"]["link"] = copy.deepcopy(status)
        await setup._commit()


async def _linked(setup: MuonSetup, status: Dict[str, Any], generation: int) -> None:
    async with setup._lock:
        doc = setup.doc
        if doc is None or not _waiting(setup, generation):
            return
        doc["steps"]["remote"].update(
            link=copy.deepcopy(status), status="done",
            account=status.get("account"), error=None)
        holder.settle(doc)  # Somebody pressed at the printer (LINK-3).
        holder.access(doc)["pressed"] = True
        if doc["state"] != "complete":
            setup.advance()
        await setup._commit()


async def _fail(setup: MuonSetup, code: str, message: str,
                detail: Optional[Dict[str, Any]] = None,
                generation: Optional[int] = None) -> None:
    async with setup._lock:
        doc = setup.doc
        if doc is None or not _waiting(setup, generation):
            return
        step = doc["steps"]["remote"]
        step["status"] = "pending"
        err = model.error(code, message)
        err["detail"].update(detail or {})
        step["error"] = err
        await setup._commit()
