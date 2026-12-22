# Zeroconf registration implementation for Moonraker
#
# Copyright (C) 2021  Clifford Roche <clifford.roche@gmail.com>
#
# This file may be distributed under the terms of the GNU GPLv3 license.
from __future__ import annotations
import socket
import asyncio
import logging
import ipaddress
import random
import uuid
from itertools import cycle
from email.utils import formatdate
from zeroconf import IPVersion
from zeroconf.asyncio import AsyncServiceInfo, AsyncZeroconf
from ..common import RequestType, TransportType

from typing import (
    TYPE_CHECKING,
    Any,
    Dict,
    Iterable,
    Iterator,
    List,
    Optional,
    Set,
    Tuple
)

if TYPE_CHECKING:
    from ..confighelper import ConfigHelper
    from ..common import WebRequest
    from .application import MoonrakerApp
    from .machine import Machine

ZC_SERVICE_TYPE = "_moonraker._tcp.local."
OCTO_SERVICE_TYPE = "_octoprint._tcp.local."
OCTO_VERSION = "1.5.0"
# Upper bound on how long shutdown will wait for an in progress rebind
ZC_REBIND_CLOSE_TIMEOUT = 5.

# MUON (KAN-475, MR-8): the TXT keys OrcaSlicer's Bonjour dialog reads from a
# Muon printer's OctoPrint record (OrcaSlicer#4, OR-2).
MUON_TXT_KEYS = ("name", "setup")
MUON_SETUP_STATES = ("new", "in_progress", "pending", "complete")

def _muon_txt(state: Dict[str, Any]) -> Dict[str, str]:
    """`name` and `setup` from a muon_setup public state.

    `name` is the identity's display form ("Walnut · 8987"), else its
    name, else the name step's value: the name the owner knows the printer
    by, which follows a rename. `setup` is the state verbatim. A key with
    nothing trustworthy to say is left out rather than guessed, which the
    slicer reads as "no status"."""
    txt: Dict[str, str] = {}
    if not isinstance(state, dict):
        return txt
    printer = state.get("printer") or {}
    steps = state.get("steps") or {}
    name_step = steps.get("name") if isinstance(steps, dict) else None
    for candidate in (
        printer.get("display") if isinstance(printer, dict) else None,
        printer.get("name") if isinstance(printer, dict) else None,
        name_step.get("value") if isinstance(name_step, dict) else None,
    ):
        if isinstance(candidate, str) and candidate.strip():
            # A TXT string is at most 255 bytes, "name=" included.
            txt["name"] = candidate.strip().encode()[:250].decode(
                "utf-8", "ignore")
            break
    if state.get("state") in MUON_SETUP_STATES:
        txt["setup"] = state["state"]
    return txt

def _fmt_addresses(addresses: Iterable[bytes]) -> str:
    parsed = sorted(str(ipaddress.ip_address(addr)) for addr in addresses)
    return ", ".join(parsed) if parsed else "none"

class AsyncRunner:
    def __init__(self, ip_version: IPVersion) -> None:
        self.ip_version = ip_version
        self.aiozc: Optional[AsyncZeroconf] = None
        # python-zeroconf enumerates the host's addresses exactly once, in
        # Zeroconf.__init__ (InterfaceChoice.All), and joins the multicast
        # groups for that snapshot.  It offers no API to rebind afterwards, so
        # an instance created before the network is up stays loopback only for
        # the life of the process.  Broadcasting updated records is not enough,
        # they would still be sent over the original sockets.  Track the
        # address set this instance was constructed against so the whole
        # instance can be rebuilt when that set changes.
        self.bound_addresses: Set[bytes] = set()
        self.rebind_lock = asyncio.Lock()
        self.closing: bool = False

    def needs_rebind(self, addresses: List[bytes]) -> bool:
        return self.aiozc is None or set(addresses) != self.bound_addresses

    async def register_services(
        self,
        infos: List[AsyncServiceInfo],
        addresses: Optional[List[bytes]] = None
    ) -> None:
        self.aiozc = AsyncZeroconf(ip_version=self.ip_version)
        self.bound_addresses = set(addresses or [])
        tasks = [
            self.aiozc.async_register_service(info, allow_name_change=True)
            for info in infos
        ]
        background_tasks = await asyncio.gather(*tasks)
        await asyncio.gather(*background_tasks)

    async def rebind_services(
        self, infos: List[AsyncServiceInfo], addresses: List[bytes]
    ) -> None:
        if self.closing:
            return
        async with self.rebind_lock:
            if self.closing or not self.needs_rebind(addresses):
                # Superseded by a rebind that completed while this call was
                # waiting on the lock
                return
            logging.info(
                "Zeroconf: local address set changed, rebinding services.  "
                f"Previous: {_fmt_addresses(self.bound_addresses)}, "
                f"current: {_fmt_addresses(addresses)}"
            )
            await self._close_instance(infos)
            try:
                await self.register_services(infos, addresses)
            except Exception:
                logging.exception("Zeroconf: failed to rebind services")
                await self._close_instance(infos)
                return
            if self.closing:
                # Shutdown began while the new instance was starting up
                await self._close_instance(infos)

    async def unregister_services(self, infos: List[AsyncServiceInfo]) -> None:
        self.closing = True
        locked = False
        try:
            await asyncio.wait_for(
                self.rebind_lock.acquire(), ZC_REBIND_CLOSE_TIMEOUT
            )
            locked = True
        except asyncio.TimeoutError:
            logging.info("Zeroconf: rebind still in progress, closing anyway")
        try:
            await self._close_instance(infos)
        finally:
            if locked:
                self.rebind_lock.release()

    async def update_services(self, infos: List[AsyncServiceInfo]) -> None:
        aiozc = self.aiozc
        if aiozc is None:
            return
        tasks = [aiozc.async_update_service(info) for info in infos]
        background_tasks = await asyncio.gather(*tasks)
        await asyncio.gather(*background_tasks)

    async def _close_instance(self, infos: List[AsyncServiceInfo]) -> None:
        # Drops the current instance unconditionally and never raises, so that
        # a subsequent rebind always starts from a known state
        aiozc = self.aiozc
        self.aiozc = None
        self.bound_addresses = set()
        if aiozc is None:
            return
        try:
            tasks = [aiozc.async_unregister_service(info) for info in infos]
            background_tasks = await asyncio.gather(*tasks)
            await asyncio.gather(*background_tasks)
        except Exception:
            logging.exception("Zeroconf: error unregistering services")
        try:
            await aiozc.async_close()
        except Exception:
            logging.exception("Zeroconf: error closing zeroconf instance")


class ZeroconfRegistrar:
    def __init__(self, config: ConfigHelper) -> None:
        self.server = config.get_server()
        hi = self.server.get_host_info()
        self.mdns_name = config.get("mdns_hostname", hi["hostname"])
        addr: str = hi["address"]
        self.ip_version = IPVersion.All
        if addr.lower() == "all":
            addr = "::"
        else:
            addr_obj = ipaddress.ip_address(addr)
            self.ip_version = (
                IPVersion.V4Only if addr_obj.version == 4 else IPVersion.V6Only
            )
        self.runner = AsyncRunner(self.ip_version)
        self.cfg_addr = addr
        self.bound_all = addr in ["0.0.0.0", "::"]
        if self.bound_all:
            self.server.register_event_handler(
                "machine:net_state_changed", self._update_service)
        self.ssdp_server: Optional[SSDPServer] = None
        if config.getboolean("enable_ssdp", False):
            self.ssdp_server = SSDPServer(config)
        self.octoprint_discovery: bool = config.getboolean(
            "octoprint_discovery", False)
        if self.octoprint_discovery:
            self.octo_model_name: str = config.get(
                "octoprint_model_name", "Moonraker"
            )
        # prefer IP or hostname in clients that understand it
        # allowed: "ip" (default), "hostname"
        self.octoprint_addr_pref: str = config.get(
            "octoprint_addr_pref", "ip"
        ).lower()
        # MUON (KAN-475, MR-8): the port the records name. [server] port is
        # where Moonraker listens, which behind a reverse proxy is not where a
        # client on the network can reach it: the M1 binds 127.0.0.1:7125 and
        # serves the LAN through nginx on 80.
        self.advertised_port: Optional[int] = config.getint(
            "advertised_port", None, minval=1, maxval=65535)
        # MUON (KAN-475, MR-8): the `name` and `setup` TXT keys a Muon-aware
        # slicer reads from the OctoPrint record (OrcaSlicer OR-2), taken from
        # muon_setup and re-announced whenever either changes. Empty until
        # muon_setup has decided what this printer is: no `setup` key reads
        # as "no status", which is better than a guessed one.
        self.muon_txt: Dict[str, str] = {}
        self.server.register_event_handler(
            "muon_setup:muon_setup_changed", self._muon_setup_changed)
        self.service_list: List[AsyncServiceInfo] = []
        self.octo_service_info: Optional[AsyncServiceInfo] = None
        self._muon_txt_lock = asyncio.Lock()
        # Set once the records are on the network. Until then a change only
        # updates `muon_txt`, and component_init catches up when it is done.
        self.registered: bool = False

    async def component_init(self) -> None:
        logging.info("Starting Zeroconf services")
        app: MoonrakerApp = self.server.lookup_component("application")
        machine: Machine = self.server.lookup_component("machine")
        app_args = self.server.get_app_args()
        instance_uuid: str = app_args["instance_uuid"]
        if (
            machine.get_provider_type().startswith("systemd") and
            "unit_name" in machine.get_moonraker_service_info()
        ):
            # Use the name of the systemd service unit to identify service
            instance_name = machine.unit_name.capitalize()
        else:
            # Use the UUID.  First 8 hex digits should be unique enough
            instance_name = f"Moonraker-{instance_uuid[:8]}"
        hi = self.server.get_host_info()
        host = self.mdns_name
        zc_service_props = {
            "uuid": instance_uuid,
            "https_port": hi["ssl_port"] if app.https_enabled() else "",
            "version": app_args["software_version"],
            "route_prefix": app.route_prefix
        }
        if self.bound_all:
            if not host:
                host = machine.public_ip
            network = machine.get_system_info()["network"]
            addresses: List[bytes] = [x for x in self._extract_ip_addresses(network)]
        else:
            if not host:
                host = self.cfg_addr
            host_addr = ipaddress.ip_address(self.cfg_addr)
            if host_addr.is_loopback:
                # Publish the service records and no address record at all.
                #
                # This branch advertises the BIND address, which is sound for
                # 192.168.x.y and wrong for a loopback bind: the record says
                # "<server>.local is 127.0.0.1", it goes out of every real
                # interface, and it carries the cache-flush bit -- so a client
                # that resolves the name is told to replace what it holds and
                # then loads its own port 80.
                #
                # It is also a name fight. On a systemd host the system mDNS
                # responder already owns and defends <hostname>.local, which is
                # what `server` here defaults to, and it publishes the real
                # address. Two publishers, one name, contradictory rdata.
                # Upstream hit exactly this in #284 -- "would typically return
                # '127.0.1.1' which would then cause an avahi-daemon conflict
                # to be detected. Avahi would then revoke it's record breaking
                # the hostname.local resolution" -- and #288 fixed it for the
                # scan path. `bound_all` and this else branch arrived
                # afterwards and reintroduced it for a non-wildcard bind.
                #
                # An empty list is the correct answer rather than a hedge: the
                # SRV target still names `server`, the system responder still
                # answers for it with addresses that are actually reachable,
                # and there is exactly one publisher per name. The NSEC that
                # ServiceInfo still emits is owned by the instance label, not
                # by `server`, so it denies nothing anyone queries.
                #
                # Guessing a real address here instead would be worse: a
                # loopback bind means this process is deliberately not on the
                # network, and the addresses it could advertise are the system
                # responder's to publish.
                addresses = []
            else:
                addresses = [host_addr.packed]
        zc_service_name = f"{instance_name} @ {host}.{ZC_SERVICE_TYPE}"
        server_name = self.mdns_name or instance_name.lower()
        port = self.advertised_port or hi["port"]
        setup = (self.server.lookup_component("muon_setup", None)
                 if self.octoprint_discovery else None)
        if setup is not None:
            # Don't advertise the "complete" fallback before stored state
            # loads. An unresolved migration can already advertise "pending".
            await setup.wait_resolved(timeout=10.0)
            state = setup.public_state()
            if (getattr(setup, "doc", None) is not None
                    or state.get("state") == "pending"):
                self.muon_txt = _muon_txt(state)
        self.service_info = AsyncServiceInfo(
            ZC_SERVICE_TYPE,
            zc_service_name,
            addresses=addresses,
            port=port,
            properties=zc_service_props,
            server=f"{server_name}.local.",
        )
        self.service_list.append(self.service_info)
        if self.octoprint_discovery:
            octo_props = {
                "version": OCTO_VERSION,
                "model": self.octo_model_name,
                "addr_pref": self.octoprint_addr_pref,
                **self.muon_txt,
            }
            self.octo_service_info = AsyncServiceInfo(
                OCTO_SERVICE_TYPE,
                f"{instance_name} {host}.{OCTO_SERVICE_TYPE}",
                addresses=addresses,
                port=port,
                properties=octo_props,
                server=f"{server_name}.local.",
            )
            self.service_list.append(self.octo_service_info)
        await self.runner.register_services(self.service_list, addresses)
        self.registered = True
        # A change that arrived while the records were being probed.
        await self._announce_muon_txt()
        if self.ssdp_server is not None:
            addr = self.cfg_addr if not self.bound_all else machine.public_ip
            if not addr or ipaddress.ip_address(self.cfg_addr).is_loopback:
                addr = machine.public_ip or f"{hi['hostname']}.local"
            name = f"{instance_name} ({host})"
            if len(name) > 64:
                name = instance_name
            await self.ssdp_server.start()
            self.ssdp_server.register_service(name, addr, port)

    async def close(self) -> None:
        await self.runner.unregister_services(self.service_list)
        if self.ssdp_server is not None:
            await self.ssdp_server.stop()

    async def _muon_setup_changed(self, state: Dict[str, Any]) -> None:
        # MUON (KAN-475, MR-8). Re-announce the OctoPrint record when the
        # printer's name or setup state changes, so a slicer browsing now
        # sees "Needs setup" turn to "Ready" without a restart.
        self.muon_txt = _muon_txt(state)
        if self.registered:
            await self._announce_muon_txt()

    async def _announce_muon_txt(self) -> None:
        async with self._muon_txt_lock:
            await self._announce_muon_txt_locked()

    async def _announce_muon_txt_locked(self) -> None:
        old = self.octo_service_info
        if old is None:
            return
        props: Dict[str, Optional[str]] = {
            k.decode(): (v.decode() if v is not None else None)
            for k, v in old.properties.items()
        }
        current = {k: props.pop(k) for k in MUON_TXT_KEYS if k in props}
        if current == self.muon_txt:
            return
        props.update(self.muon_txt)
        # A fresh info rather than mutating the registered one: zeroconf
        # caches the TXT record on the info, and the registry replaces an
        # entry by name. `old.name` is the name it was registered under,
        # including any rename allow_name_change made.
        new = AsyncServiceInfo(
            old.type,
            old.name,
            addresses=old.addresses_by_version(IPVersion.All),
            port=old.port,
            properties=props,
            server=old.server,
        )
        try:
            await self.runner.update_services([new])
        except Exception:
            logging.exception("Zeroconf: error re-announcing the OctoPrint record")
            return
        self.service_list[self.service_list.index(old)] = new
        self.octo_service_info = new

    async def _update_service(self, network: Dict[str, Any]) -> None:
        # A TXT replacement must commit before a rebind snapshots the records.
        async with self._muon_txt_lock:
            await self._update_service_locked(network)

    async def _update_service_locked(self, network: Dict[str, Any]) -> None:
        if self.bound_all:
            try:
                addresses = [x for x in self._extract_ip_addresses(network)]
                for info in self.service_list:
                    info.addresses = addresses
                if self.runner.needs_rebind(addresses):
                    # New sockets are required, the current zeroconf instance
                    # is bound to a stale set of local addresses
                    await self.runner.rebind_services(
                        self.service_list, addresses
                    )
                else:
                    await self.runner.update_services(self.service_list)
            except Exception:
                logging.exception("Zeroconf: error processing network update")

    def _extract_ip_addresses(self, network: Dict[str, Any]) -> Iterator[bytes]:
        for ifname, ifinfo in network.items():
            for addr_info in ifinfo["ip_addresses"]:
                if addr_info["is_link_local"]:
                    continue
                addr_obj = ipaddress.ip_address(addr_info["address"])
                ver = addr_obj.version
                if (
                    (self.ip_version == IPVersion.V4Only and ver == 6) or
                    (self.ip_version == IPVersion.V6Only and ver == 4)
                ):
                    continue
                yield addr_obj.packed


SSDP_ADDR = ("239.255.255.250", 1900)
SSDP_SERVER_ID = "Moonraker SSDP/UPNP Server"
SSDP_MAX_AGE = 1800
SSDP_DEVICE_TYPE = "urn:arksine.github.io:device:Moonraker:1"
SSDP_DEVICE_XML = """
<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0" configId="{config_id}">
    <specVersion>
        <major>2</major>
        <minor>0</minor>
    </specVersion>
    <device>
        <deviceType>{device_type}</deviceType>
        <friendlyName>{friendly_name}</friendlyName>
        <manufacturer>Arksine</manufacturer>
        <manufacturerURL>https://github.com/Arksine/moonraker</manufacturerURL>
        <modelDescription>API Server for Klipper</modelDescription>
        <modelName>Moonraker</modelName>
        <modelNumber>{model_number}</modelNumber>
        <modelURL>https://github.com/Arksine/moonraker</modelURL>
        <serialNumber>{serial_number}</serialNumber>
        <UDN>uuid:{device_uuid}</UDN>
        <presentationURL>{presentation_url}</presentationURL>
    </device>
</root>
""".strip()

class SSDPServer(asyncio.protocols.DatagramProtocol):
    def __init__(self, config: ConfigHelper) -> None:
        self.server = config.get_server()
        self.unique_id = uuid.UUID(self.server.get_app_args()["instance_uuid"])
        self.name: str = "Moonraker"
        self.base_url: str = ""
        self.response_headers: List[str] = []
        self.registered: bool = False
        self.running: bool = False
        self.close_fut: Optional[asyncio.Future] = None
        self.response_handle: Optional[asyncio.TimerHandle] = None
        eventloop = self.server.get_event_loop()
        self.boot_id = int(eventloop.get_loop_time())
        self.config_id = 1
        self.ad_timer = eventloop.register_timer(self._advertise_presence)
        self.server.register_endpoint(
            "/server/zeroconf/ssdp",
            RequestType.GET,
            self._handle_xml_request,
            transports=TransportType.HTTP,
            wrap_result=False,
            content_type="application/xml",
            auth_required=False
        )

    def _create_ssdp_socket(
        self,
        source_addr: Tuple[str, int] = ("0.0.0.0", 0),
        target_addr: Tuple[str, int] = SSDP_ADDR
    ) -> socket.socket:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        except AttributeError:
            pass
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        source_ip = socket.inet_aton(source_addr[0])
        target_ip = socket.inet_aton(target_addr[0])
        ip_combo = target_ip + source_ip
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, source_ip)
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, ip_combo)
        return sock

    async def start(self) -> None:
        if self.running:
            return
        try:
            sock = self._create_ssdp_socket()
            sock.settimeout(0)
            sock.setblocking(False)
            sock.bind(("", SSDP_ADDR[1]))
            _loop = asyncio.get_running_loop()
            ret = await _loop.create_datagram_endpoint(lambda: self, sock=sock)
            self.transport, _ = ret
        except (socket.error, OSError):
            return
        self.running = True

    async def stop(self) -> None:
        if not self.running:
            return
        self.running = False
        self.ad_timer.stop()
        if self.response_handle is not None:
            self.response_handle.cancel()
            self.response_handle = None
        if self.transport.is_closing():
            logging.info("Transport already closing")
            return
        for notification in self._build_notifications("ssdp:byebye"):
            self.transport.sendto(notification, SSDP_ADDR)
        self.close_fut = self.server.get_event_loop().create_future()
        self.transport.close()
        try:
            await asyncio.wait_for(self.close_fut, 2.)
        except asyncio.TimeoutError:
            pass
        self.close_fut = None

    def register_service(
        self, name: str, host_name_or_ip: str, port: int
    ) -> None:
        if len(name) > 64:
            name = name[:64]
        self.name = name
        app: MoonrakerApp = self.server.lookup_component("application")
        self.base_url = f"http://{host_name_or_ip}:{port}{app.route_prefix}"
        self.response_headers = [
            f"USN: uuid:{self.unique_id}::upnp:rootdevice",
            f"LOCATION: {self.base_url}/server/zeroconf/ssdp",
            "ST: upnp:rootdevice",
            "EXT:",
            f"SERVER: {SSDP_SERVER_ID}",
            f"CACHE-CONTROL: max-age={SSDP_MAX_AGE}",
            f"BOOTID.UPNP.ORG: {self.boot_id}",
            f"CONFIGID.UPNP.ORG: {self.config_id}",
        ]
        self.registered = True
        advertisements = self._build_notifications("ssdp:alive")
        if self.running:
            for ad in advertisements:
                self.transport.sendto(ad, SSDP_ADDR)
        self.advertisements = cycle(advertisements)
        self.ad_timer.start()

    async def _handle_xml_request(self, web_request: WebRequest) -> str:
        if not self.registered:
            raise self.server.error("Moonraker SSDP Device not registered", 404)
        app_args = self.server.get_app_args()
        return SSDP_DEVICE_XML.format(
            device_type=SSDP_DEVICE_TYPE,
            config_id=str(self.config_id),
            friendly_name=self.name,
            model_number=app_args["software_version"],
            serial_number=self.unique_id.hex,
            device_uuid=str(self.unique_id),
            presentation_url=self.base_url
        )

    def _advertise_presence(self, eventtime: float) -> float:
        if self.running and self.registered:
            cur_ad = next(self.advertisements)
            self.transport.sendto(cur_ad, SSDP_ADDR)
        delay = random.uniform(SSDP_MAX_AGE / 6., SSDP_MAX_AGE / 3.)
        return eventtime + delay

    def connection_made(
        self, transport: asyncio.transports.BaseTransport
    ) -> None:
        logging.debug("SSDP Server Connected")

    def connection_lost(self, exc: Exception | None) -> None:
        logging.debug("SSDP Server Disconnected")
        if self.close_fut is not None:
            self.close_fut.set_result(None)

    def pause_writing(self) -> None:
        logging.debug("SSDP Pause Writing Requested")

    def resume_writing(self) -> None:
        logging.debug("SSDP Resume Writing Requested")

    def datagram_received(self, data: bytes, addr: tuple[str | Any, int]) -> None:
        if not self.registered:
            return
        try:
            parts = data.decode().split("\r\n\r\n", maxsplit=1)
            header = parts[0]
        except ValueError:
            logging.exception("Data Decode Error")
            return
        hlines = header.splitlines()
        ssdp_command = hlines[0].strip()
        headers = {}
        for line in hlines[1:]:
            parts = line.strip().split(":", maxsplit=1)
            if len(parts) < 2:
                continue
            headers[parts[0].upper()] = parts[1].strip()
        if (
            ssdp_command != "M-SEARCH * HTTP/1.1" or
            headers.get("MAN") != '"ssdp:discover"'
        ):
            # Not a discovery request
            return
        if headers.get("ST") not in ["upnp:rootdevice", "ssdp:all"]:
            # Service Type doesn't apply
            return
        if self.response_handle is not None:
            # response in progress
            return
        if "MX" in headers:
            delay_time = random.uniform(0, float(headers["MX"]))
            eventloop = self.server.get_event_loop()
            self.response_handle = eventloop.delay_callback(
                delay_time, self._respond_to_discovery, addr
            )
        else:
            self._respond_to_discovery(addr)

    def _respond_to_discovery(self, addr: tuple[str | Any, int]) -> None:
        if not self.running:
            return
        self.response_handle = None
        response: List[str] = ["HTTP/1.1 200 OK"]
        response.extend(self.response_headers)
        response.append(f"DATE: {formatdate(usegmt=True)}")
        response.extend(["", ""])
        self.transport.sendto("\r\n".join(response).encode(), addr)

    def _build_notifications(self, nts: str) -> List[bytes]:
        notifications: List[bytes] = []
        notify_types = [
            ("upnp:rootdevice", f"uuid:{self.unique_id}::upnp:rootdevice"),
            (f"uuid:{self.unique_id}", f"uuid:{self.unique_id}"),
            (SSDP_DEVICE_TYPE, f"uuid:{self.unique_id}::{SSDP_DEVICE_TYPE}")
        ]
        for (nt, usn) in notify_types:
            notifications.append(
                "\r\n".join([
                    "NOTIFY * HTTP/1.1",
                    f"HOST: {SSDP_ADDR[0]}:{SSDP_ADDR[1]}",
                    f"NTS: {nts}",
                    f"NT: {nt}",
                    f"USN: {usn}",
                    f"LOCATION: {self.base_url}/server/zeroconf/ssdp",
                    "EXT:",
                    f"SERVER: {SSDP_SERVER_ID}",
                    f"CACHE-CONTROL: max-age={SSDP_MAX_AGE}",
                    f"BOOTID.UPNP.ORG: {self.boot_id}",
                    f"CONFIGID.UPNP.ORG: {self.config_id}",
                    "",
                    ""
                ]).encode()
            )
        return notifications

    def error_received(self, exc: Exception) -> None:
        logging.info(f"SSDP Server Error: {exc}")


def load_component(config: ConfigHelper) -> ZeroconfRegistrar:
    return ZeroconfRegistrar(config)
