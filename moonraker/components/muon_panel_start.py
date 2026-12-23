# MUON: confirm a print start at the printer's own screen.
# Loaded by components/muon_panel.py, not a component of its own.
#
#   POST server.muon.panel.confirm_start   {hold_id?}
#
# Klipper's m1_machine can hold a print start until someone at the printer
# confirms it (status: m1_machine.gate.awaiting_start, with gate.hold_id).
# The confirmation is Klipper's webhook machine/start_confirm, which answers
# {released, reason?, missing?, hold_id?}. This endpoint forwards to it, for
# the callers in may_confirm_start() below and nobody else.
#
# The webhook is listed in klippy_connection.PRIVATE_KLIPPY_ENDPOINTS, so this
# module is how Moonraker reaches it.
#
# The status needs nothing from here: m1_machine.gate (awaiting_start,
# hold_id, start_hold) comes with Klipper's printer objects, which every
# client already subscribes to.
from __future__ import annotations

from typing import TYPE_CHECKING, Any, Dict, Optional

from .. import muon_floor
from ..common import RequestType, WebRequest
from ..utils.exceptions import BodyError, ServerError

if TYPE_CHECKING:
    from ..server import Server

ENDPOINT = "/server/muon/panel/confirm_start"
KLIPPY_ENDPOINT = "machine/start_confirm"
#: What a client shows a caller that may not confirm.
NOT_HERE = "Press Start on the printer's screen."
#: What a client shows when the printer's firmware has no confirmation.
NOT_AVAILABLE = "Confirming a start is not available on this printer yet."


def may_confirm_start(transport: Any, ip_addr: Any) -> bool:
    """Who may confirm a start: the one place that decides it.

    Today, the printer's own screen only: a request whose real address is the
    machine itself (muon_floor.local_address, the address the floor trusts).
    The gateway's placeholder addresses (192.0.2.x) are not loopback, and a
    request with no address (the unix socket, MQTT) is refused.
    """
    return muon_floor.local_address(ip_addr)


def refusal(status: int, reason: str, message: str,
            **fields: Any) -> BodyError:
    return BodyError(message, status,
                     {"reason": reason, "message": message, **fields})


class PanelStart:
    def __init__(self, server: Server) -> None:
        self.server = server
        server.register_endpoint(ENDPOINT, RequestType.POST, self._confirm)

    async def _confirm(self, web_request: WebRequest) -> Dict[str, Any]:
        if not may_confirm_start(web_request.transport,
                                 web_request.get_ip_address()):
            raise refusal(403, "not_here", NOT_HERE)
        hold_id: Optional[int] = web_request.get_int("hold_id", None)
        args: Dict[str, Any] = {}
        if hold_id is not None:
            args["hold_id"] = hold_id
        klippy = self.server.lookup_component("klippy_connection")
        apis = self.server.lookup_component("klippy_apis")
        try:
            result = await klippy.request(
                WebRequest(KLIPPY_ENDPOINT, args, transport=apis))
        except ServerError as err:
            # Klipper's webhooks.get_callback: "webhooks: No registered
            # callback for path '<path>'".
            if "no registered callback" in str(err).lower():
                # An older Klipper: nothing to confirm with.
                raise refusal(501, "not_available", NOT_AVAILABLE) from None
            raise
        if not isinstance(result, dict):
            raise ServerError("Unexpected answer from Klipper", 502)
        return result
