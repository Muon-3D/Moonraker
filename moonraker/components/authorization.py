# API Key Based Authorization
#
# Copyright (C) 2020 Eric Callahan <arksine.code@gmail.com>
#
# This file may be distributed under the terms of the GNU GPLv3 license

from __future__ import annotations
import asyncio
import base64
import uuid
import hashlib
import secrets
import os
import time
import datetime
import ipaddress
import re
import socket
import stat
import logging
from urllib.parse import urlsplit
from tornado.web import HTTPError
from libnacl.sign import Signer, Verifier
from ..utils import json_wrapper as jsonw
from ..common import RequestType, TransportType, SqlTableDefinition, UserInfo
from .. import muon_floor
from .. import muon_onlink

# Annotation imports
from typing import (
    TYPE_CHECKING,
    Any,
    Tuple,
    Optional,
    Union,
    Dict,
    List,
)

if TYPE_CHECKING:
    from ..confighelper import ConfigHelper
    from ..common import WebRequest
    from .websockets import WebsocketManager
    from tornado.httputil import HTTPServerRequest
    from .database import MoonrakerDatabase as DBComp
    from .database import DBProviderWrapper
    from .ldap import MoonrakerLDAP
    IPAddr = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]
    IPNetwork = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]
    OneshotToken = Tuple[IPAddr, Optional[UserInfo], asyncio.Handle]

# Helpers for base64url encoding and decoding
def base64url_encode(data: bytes) -> bytes:
    return base64.urlsafe_b64encode(data).rstrip(b"=")

def base64url_decode(data: str) -> bytes:
    pad_cnt = len(data) % 4
    if pad_cnt:
        data += "=" * (4 - pad_cnt)
    return base64.urlsafe_b64decode(data)


ONESHOT_TIMEOUT = 5
TRUSTED_CONNECTION_TIMEOUT = 3600
FQDN_CACHE_TIMEOUT = 84000
PRUNE_CHECK_TIME = 300.

USER_TABLE = "authorized_users"
AUTH_SOURCES = ["moonraker", "ldap"]
HASH_ITER = 100000
# Sign-ins that did not succeed, counted per address and user name over the
# last LOGIN_FAILURE_TIME seconds.  From LOGIN_FAILURE_LIMIT on, a caller with
# an address of its own is refused.  Where many callers share one address (a
# proxy that does not say who is behind it) refusing would let any one of them
# shut out the rest, so there each attempt only waits LOGIN_SLOW_DELAY first,
# and the right password still gets in.  User names that do not exist are all
# counted as one, so made-up names take no memory.
LOGIN_FAILURE_LIMIT = 10
LOGIN_FAILURE_TIME = 60.
LOGIN_SLOW_DELAY = 3.
API_USER = "_API_KEY_USER_"
TRUSTED_USER = "_TRUSTED_USER_"
RESERVED_USERS = [API_USER, TRUSTED_USER]
JWT_EXP_TIME = datetime.timedelta(hours=1)
# MUON, KAN-9774: all a signed-out guest through muon-link may do while the
# connection password is set: discovery, and the no-access emergency stop
# (muon-link's Principal::NearbyEstop). HTTP (path, verb); the last two are the
# transports only, and every call made over them is checked by endpoint.
PASSWORD_GUEST_REQUESTS = frozenset((
    ("/server/info", "GET"),
    ("/access/info", "GET"),
    ("/server/muon/identity", "GET"),
    ("/printer/emergency_stop", "POST"),
    ("/websocket", "GET"),
    ("/server/jsonrpc", "POST"),
))
# The same by API endpoint. The stop is Klipper's own, registered without a
# path, and its JSON-RPC call carries no meaningful verb.
PASSWORD_GUEST_CALLS = frozenset((
    "/server/info", "/access/info", "/server/muon/identity", "emergency_stop",
))
# MUON, KAN-12440: the one request a signed-out caller on the printer's own
# networks may make whether or not sign-in is required, unless the owner has
# switched "Anyone nearby can emergency-stop" off. muon-link publishes the
# switch in this file.
NEARBY_STOP_REQUEST = ("/printer/emergency_stop", "POST")
# And the one read such a caller may always make, to find out which printer it
# is. aux_api_proxy answers nobody signed in with the name and identity only.
NEARBY_IDENTITY_REQUEST = ("/server/muon/identity", "GET")
NEARBY_ESTOP_PATH = "/run/muon-link/nearby_estop"
# MUON, KAN-12440: what a no-access stop token is accepted on: the stop, and the
# two transports its JSON-RPC form comes over, where each call is checked.
NEARBY_STOP_TOKEN_REQUESTS = frozenset((
    ("/printer/emergency_stop", "POST"),
    ("/websocket", "GET"),
    ("/server/jsonrpc", "POST"),
))
# muon_gateway token levels above a signed-out guest. No level at all, or one
# this module does not know, is a signed-out guest (KAN-877).
SIGNED_IN_LEVELS = frozenset(("signed_in_guest", "member", "admin"))
JWT_HEADER = {
    'alg': "EdDSA",
    'typ': "JWT"
}

class UserSqlDefinition(SqlTableDefinition):
    name = USER_TABLE
    prototype = (
        f"""
        {USER_TABLE} (
            username TEXT PRIMARY KEY NOT NULL,
            password TEXT NOT NULL,
            created_on REAL NOT NULL,
            salt TEXT NOT NULL,
            source TEXT NOT NULL,
            jwt_secret TEXT,
            jwk_id TEXT,
            groups pyjson
        )
        """
    )
    version = 1

    def migrate(self, last_version: int, db_provider: DBProviderWrapper) -> None:
        if last_version == 0:
            users: Dict[str, Dict[str, Any]]
            users = db_provider.get_namespace("authorized_users")
            api_user = users.pop(API_USER, {})
            if not isinstance(api_user, dict):
                api_user = {}
            user_vals: List[Tuple[Any, ...]] = [
                UserInfo(
                    username=API_USER,
                    password=api_user.get("api_key", uuid.uuid4().hex),
                    created_on=api_user.get("created_on", time.time())
                ).as_tuple()
            ]
            for key, user in users.items():
                if not isinstance(user, dict):
                    logging.info(
                        f"Auth migration, skipping invalid value: {key} {user}"
                    )
                    continue
                user_vals.append(UserInfo(**user).as_tuple())
            placeholders = ",".join("?" * len(user_vals[0]))
            conn = db_provider.connection
            with conn:
                conn.executemany(
                    f"INSERT OR IGNORE INTO {USER_TABLE} VALUES({placeholders})",
                    user_vals
                )
            db_provider.wipe_local_namespace("authorized_users")

class Authorization:
    def __init__(self, config: ConfigHelper) -> None:
        self._credential_lock = asyncio.Lock()
        # Password hashes are made off the loop, one at a time
        self._hash_lock = asyncio.Semaphore(1)
        self._login_failures: Dict[Tuple[IPAddr, str], List[float]] = {}
        self.server = config.get_server()
        self.login_timeout = config.getint('login_timeout', 90)
        self.force_logins = config.getboolean('force_logins', False)
        self.nearby_estop_path = config.get(
            'nearby_estop_path', NEARBY_ESTOP_PATH)
        self.default_source = config.get('default_source', "moonraker").lower()
        self.enable_api_key = config.getboolean('enable_api_key', True)
        self.max_logins = config.getint("max_login_attempts", None, above=0)
        self.failed_logins: Dict[IPAddr, int] = {}
        self.fqdn_cache: Dict[IPAddr, Dict[str, Any]] = {}
        if self.default_source not in AUTH_SOURCES:
            self.server.add_warning(
                "[authorization]: option 'default_source' - Invalid "
                f"value '{self.default_source}', falling back to "
                "'moonraker'."
            )
            self.default_source = "moonraker"
        self.ldap: Optional[MoonrakerLDAP] = None
        if config.has_section("ldap"):
            self.ldap = self.server.load_component(config, "ldap", None)
        if self.default_source == "ldap" and self.ldap is None:
            self.server.add_warning(
                "[authorization]: Option 'default_source' set to 'ldap',"
                " however [ldap] section failed to load or not configured"
            )
        database: DBComp = self.server.lookup_component('database')
        self.user_table = database.register_table(UserSqlDefinition())
        self.users: Dict[str, UserInfo] = {}
        self.api_key = uuid.uuid4().hex
        hi = self.server.get_host_info()
        self.issuer = f"http://{hi['hostname']}:{hi['port']}"
        self.public_jwks: Dict[str, Dict[str, Any]] = {}
        self.trusted_users: Dict[IPAddr, Dict[str, Any]] = {}
        self.oneshot_tokens: Dict[str, OneshotToken] = {}

        # Get allowed cors domains
        self.cors_domains: List[str] = []
        for domain in config.getlist('cors_domains', []):
            bad_match = re.search(r"^.+\.[^:]*\*", domain)
            if bad_match is not None:
                self.server.add_warning(
                    f"[authorization]: Unsafe domain '{domain}' in option "
                    f"'cors_domains'. Wildcards are not permitted in the"
                    " top level domain."
                )
                continue
            if domain.endswith("/"):
                self.server.add_warning(
                    f"[authorization]: Invalid domain '{domain}' in option "
                    "'cors_domains'.  Domain's cannot contain a trailing "
                    "slash."
                )
            else:
                self.cors_domains.append(
                    domain.replace(".", "\\.").replace("*", ".*"))

        # Get Trusted Clients
        self.trusted_ips: List[IPAddr] = []
        self.trusted_ranges: List[IPNetwork] = []
        self.trusted_domains: List[str] = []
        for val in config.getlist('trusted_clients', []):
            # Check IP address
            try:
                tc = ipaddress.ip_address(val)
            except ValueError:
                pass
            else:
                self.trusted_ips.append(tc)
                continue
            # Check ip network
            try:
                tn = ipaddress.ip_network(val)
            except ValueError as e:
                if "has host bits set" in str(e):
                    self.server.add_warning(
                        f"[authorization]: Invalid CIDR expression '{val}' "
                        "in option 'trusted_clients'")
                    continue
                pass
            else:
                self.trusted_ranges.append(tn)
                continue
            # Check hostname
            match = re.match(r"([a-z0-9]+(-[a-z0-9]+)*\.?)+[a-z]{2,}$", val)
            if match is not None:
                self.trusted_domains.append(val.lower())
            else:
                self.server.add_warning(
                    f"[authorization]: Invalid domain name '{val}' "
                    "in option 'trusted_clients'")

        # MUON, SEC-1: a browser on the LAN often arrives from its global IPv6
        # address, which no static entry above can cover without opening the
        # printer to the internet. See muon_onlink.py.
        self.onlink_prefixes: Optional[muon_onlink.OnlinkPrefixes] = None
        if config.getboolean('trust_onlink_ipv6', False):
            self.onlink_prefixes = muon_onlink.OnlinkPrefixes()

        t_clients = "\n".join(
            (["on-link IPv6 prefixes"] if self.onlink_prefixes else []) +
            [str(ip) for ip in self.trusted_ips] +
            [str(rng) for rng in self.trusted_ranges] +
            self.trusted_domains)
        c_domains = "\n".join(self.cors_domains)

        logging.info(
            f"Authorization Configuration Loaded\n"
            f"Trusted Clients:\n{t_clients}\n"
            f"CORS Domains:\n{c_domains}")

        eventloop = self.server.get_event_loop()
        self.prune_timer = eventloop.register_timer(
            self._prune_conn_handler)

        # Register Authorization Endpoints
        self.server.register_endpoint(
            "/access/login", RequestType.POST, self._handle_login,
            transports=TransportType.HTTP | TransportType.WEBSOCKET,
            auth_required=False
        )
        self.server.register_endpoint(
            "/access/logout", RequestType.POST, self._handle_logout,
            transports=TransportType.HTTP | TransportType.WEBSOCKET
        )
        self.server.register_endpoint(
            "/access/refresh_jwt", RequestType.POST, self._handle_refresh_jwt,
            transports=TransportType.HTTP | TransportType.WEBSOCKET,
            auth_required=False
        )
        self.server.register_endpoint(
            "/access/user", RequestType.all(), self._handle_user_request,
            transports=TransportType.HTTP | TransportType.WEBSOCKET
        )
        self.server.register_endpoint(
            "/access/users/list", RequestType.GET, self._handle_list_request,
            transports=TransportType.HTTP | TransportType.WEBSOCKET
        )
        self.server.register_endpoint(
            "/access/user/password", RequestType.POST, self._handle_password_reset,
            transports=TransportType.HTTP | TransportType.WEBSOCKET
        )
        self.server.register_endpoint(
            "/access/api_key", RequestType.GET | RequestType.POST,
            self._handle_apikey_request,
            transports=TransportType.HTTP | TransportType.WEBSOCKET
        )
        self.server.register_endpoint(
            "/access/oneshot_token", RequestType.GET, self._handle_oneshot_request,
            transports=TransportType.HTTP | TransportType.WEBSOCKET
        )
        self.server.register_endpoint(
            "/access/info", RequestType.GET, self._handle_info_request,
            transports=TransportType.HTTP | TransportType.WEBSOCKET,
            auth_required=False
        )
        wsm: WebsocketManager = self.server.lookup_component("websockets")
        wsm.register_notification("authorization:user_created")
        wsm.register_notification(
            "authorization:user_deleted", event_type="logout"
        )
        wsm.register_notification(
            "authorization:user_logged_out", event_type="logout"
        )

    async def component_init(self) -> None:
        # Populate users from database
        cursor = await self.user_table.execute(f"SELECT * FROM {USER_TABLE}")
        self.users = {row[0]: UserInfo(**dict(row)) for row in await cursor.fetchall()}
        need_sync = self._initialize_users()
        if need_sync:
            await self._sync_user_table()
        self.prune_timer.start(delay=PRUNE_CHECK_TIME)

    async def _sync_user(self, username: str) -> None:
        user = self.users[username]
        vals = user.as_tuple()
        placeholders = ",".join("?" * len(vals))
        async with self.user_table as tx:
            await tx.execute(
                f"REPLACE INTO {USER_TABLE} VALUES({placeholders})", vals
            )

    async def _sync_user_table(self) -> None:
        async with self.user_table as tx:
            await tx.execute(f"DELETE FROM {USER_TABLE}")
            user_vals: List[Tuple[Any, ...]]
            user_vals = [user.as_tuple() for user in self.users.values()]
            if not user_vals:
                return
            placeholders = ",".join("?" * len(user_vals[0]))
            await tx.executemany(
                f"INSERT INTO {USER_TABLE} VALUES({placeholders})", user_vals
            )

    def _initialize_users(self) -> bool:
        need_sync = False
        api_user: Optional[UserInfo] = self.users.get(API_USER, None)
        if api_user is None:
            need_sync = True
            self.users[API_USER] = UserInfo(username=API_USER, password=self.api_key)
        else:
            self.api_key = api_user.password
        for username, user_info in list(self.users.items()):
            if username == API_USER:
                continue
            # generate jwks for valid users
            if user_info.jwt_secret is not None:
                try:
                    priv_key = self._load_private_key(user_info.jwt_secret)
                    jwk_id = user_info.jwk_id
                    assert jwk_id is not None
                except (self.server.error, KeyError, AssertionError):
                    logging.info("Invalid jwk found for user, removing")
                    user_info.jwt_secret = None
                    user_info.jwk_id = None
                    self.users[username] = user_info
                    need_sync = True
                    continue
                self.public_jwks[jwk_id] = self._generate_public_jwk(priv_key)
        return need_sync

    async def _handle_apikey_request(self, web_request: WebRequest) -> str:
        if web_request.get_request_type() == RequestType.POST:
            self.api_key = uuid.uuid4().hex
            self.users[API_USER].password = self.api_key
            await self._sync_user(API_USER)
        return self.api_key

    async def _handle_oneshot_request(self, web_request: WebRequest) -> str:
        ip = web_request.get_ip_address()
        assert ip is not None
        user_info = web_request.get_current_user()
        return self.get_oneshot_token(ip, user_info)

    async def _handle_login(self, web_request: WebRequest) -> Dict[str, Any]:
        ip = web_request.get_ip_address()
        if ip is not None and self.check_logins_maxed(ip):
            raise HTTPError(
                401, "Unauthorized, Maximum Login Attempts Reached"
            )
        key: Optional[Tuple[IPAddr, str]] = None
        if ip is not None:
            name = web_request.get_str('username', "")
            key = (ip, name if name in self.users else "")
            await self._limit_sign_in(key)
        try:
            ret = await self._login_jwt_user(web_request)
        except asyncio.CancelledError:
            raise
        except Exception:
            if ip is not None:
                failed = self.failed_logins.get(ip, 0)
                self.failed_logins[ip] = failed + 1
            raise
        if ip is not None:
            self.failed_logins.pop(ip, None)
        if key is not None:
            self._login_failures.pop(key, None)
        return ret

    async def _limit_sign_in(self, key: Tuple[IPAddr, str]) -> None:
        # The address is the client's own as the printer's proxy gives it
        # (Moonraker listens on loopback only).  The proxy's stand-in
        # addresses and loopback are shared by whoever is behind them.
        ip = key[0]
        now = time.monotonic()
        recent = [t for t in self._login_failures.get(key, ())
                  if now - t < LOGIN_FAILURE_TIME]
        over = len(recent) >= LOGIN_FAILURE_LIMIT
        shared = (muon_floor.local_address(ip)
                  or ip in muon_floor.GATEWAY_ADDRESSES)
        if over and not shared:
            raise self.server.error(
                "Too many failed sign-ins. Try again in a minute.", 429)
        # Counted now, taken back on success: ones still being checked count
        self._login_failures[key] = (recent + [now])[-LOGIN_FAILURE_LIMIT:]
        if over:
            await asyncio.sleep(LOGIN_SLOW_DELAY)

    async def _hash_password(self, password: str, salt: bytes) -> str:
        # A fraction of a second of work: everything else goes on meanwhile
        async with self._hash_lock:
            digest = await asyncio.get_running_loop().run_in_executor(
                None, hashlib.pbkdf2_hmac,
                'sha256', password.encode(), salt, HASH_ITER)
        return digest.hex()

    async def _handle_logout(self, web_request: WebRequest) -> Dict[str, str]:
        async with self._credential_lock:
            return await self._logout_user(web_request)

    async def _logout_user(self, web_request: WebRequest) -> Dict[str, str]:
        user_info = web_request.get_current_user()
        if user_info is None:
            raise self.server.error("No user logged in")
        username: str = user_info.username
        if username in RESERVED_USERS:
            raise self.server.error(
                f"Invalid log out request for user {username}")
        jwk_id: Optional[str] = self.users[username].jwk_id
        self.users[username].jwt_secret = None
        self.users[username].jwk_id = None
        if jwk_id is not None:
            self.public_jwks.pop(jwk_id, None)
        await self._sync_user(username)
        eventloop = self.server.get_event_loop()
        eventloop.delay_callback(
            .005, self.server.send_event, "authorization:user_logged_out",
            {'username': username}
        )
        return {
            "username": username,
            "action": "user_logged_out"
        }

    def _login_default_source(self, username: str) -> str:
        if muon_floor.is_panel_login(self.users.get(username)):
            return "moonraker"
        return self.default_source

    async def _handle_info_request(self, web_request: WebRequest) -> Dict[str, Any]:
        sources = ["moonraker"]
        if self.ldap is not None:
            sources.append("ldap")
        req_ip = web_request.ip_addr
        login_req = muon_floor.login_required(
            self.force_logins or self.panel_login_set(), len(self.users), req_ip)
        request_trusted: Optional[bool] = None
        user = web_request.get_current_user()
        if user is not None and user.username == TRUSTED_USER:
            request_trusted = True
        elif req_ip is not None:
            request_trusted = await self._check_authorized_ip(req_ip)
        return {
            "default_source": self._login_default_source(muon_floor.PANEL_LOGIN_USER),
            "available_sources": sources,
            "login_required": login_req,
            "trusted": request_trusted
        }

    async def _handle_refresh_jwt(self,
                                  web_request: WebRequest
                                  ) -> Dict[str, str]:
        refresh_token: str = web_request.get_str('refresh_token')
        try:
            user_info = self.decode_jwt(refresh_token, token_type="refresh")
        except Exception:
            raise self.server.error("Invalid Refresh Token", 401)
        conn = web_request.get_client_connection()
        ip = web_request.get_ip_address()
        if ip is None and conn is not None and not web_request.is_plain_http():
            ip = conn.authentication_ip
        if not self.panel_password_allows(user_info, ip):
            raise self.server.error("Panel password authentication required", 401)
        username: str = user_info.username
        if user_info.jwt_secret is None or user_info.jwk_id is None:
            raise self.server.error("User not logged in", 401)
        private_key = self._load_private_key(user_info.jwt_secret)
        jwk_id: str = user_info.jwk_id
        token = self._generate_jwt(username, jwk_id, private_key)
        return {
            'username': username,
            'token': token,
            'source': user_info.source,
            'action': 'user_jwt_refresh'
        }

    async def _handle_user_request(
        self, web_request: WebRequest
    ) -> Dict[str, Any]:
        req_type = web_request.get_request_type()
        if req_type == RequestType.GET:
            user = web_request.get_current_user()
            if user is None:
                return {
                    "username": None,
                    "source": None,
                    "created_on": None,
                }
            else:
                return {
                    "username": user.username,
                    "source": user.source,
                    "created_on": user.created_on
                }
        elif req_type == RequestType.POST:
            # Create User
            return await self._login_jwt_user(web_request, create=True)
        elif req_type == RequestType.DELETE:
            # Delete User
            return await self._delete_jwt_user(web_request)
        raise self.server.error("Invalid Request Method")

    async def _handle_list_request(self,
                                   web_request: WebRequest
                                   ) -> Dict[str, List[Dict[str, Any]]]:
        user_list = []
        for user in self.users.values():
            if user.username == API_USER:
                continue
            user_list.append({
                'username': user.username,
                'source': user.source,
                'created_on': user.created_on
            })
        return {
            'users': user_list
        }

    async def _handle_password_reset(self,
                                     web_request: WebRequest
                                     ) -> Dict[str, str]:
        password: str = web_request.get_str('password')
        new_pass: str = web_request.get_str('new_password')
        user_info = web_request.get_current_user()
        if user_info is None:
            raise self.server.error("No Current User")
        username = user_info.username
        if user_info.source == "ldap":
            raise self.server.error(
                f"Can´t Reset password for ldap user {username}")
        if username in RESERVED_USERS:
            raise self.server.error(
                f"Invalid Reset Request for user {username}")
        # MUON, SEC-6: the panel's login changes only at the panel.
        if username == muon_floor.PANEL_LOGIN_USER:
            raise self.server.error(
                "This password can only be changed at the printer's panel.", 403)
        salt = bytes.fromhex(user_info.salt)
        current_pass = user_info.password
        hashed_pass = await self._hash_password(password, salt)
        if hashed_pass != current_pass:
            raise self.server.error("Invalid Password")
        new_hashed_pass = await self._hash_password(new_pass, salt)
        if (self.users.get(username) is not user_info
                or user_info.password != current_pass):
            raise self.server.error("The user changed meanwhile", 409)
        self.users[username].password = new_hashed_pass
        await self._sync_user(username)
        return {
            'username': username,
            'action': "user_password_reset"
        }

    async def _login_jwt_user(
        self, web_request: WebRequest, create: bool = False
    ) -> Dict[str, Any]:
        username = web_request.get_str('username')
        password = web_request.get_str('password')
        source = web_request.get_str(
            'source', self._login_default_source(username)).lower()
        conn = web_request.get_client_connection()
        ip = web_request.get_ip_address()
        if ip is None and conn is not None and not web_request.is_plain_http():
            ip = conn.authentication_ip
        self._check_login_request(username, source, ip, create)
        if source == "ldap":
            assert self.ldap is not None
            # An external server must not hold up the panel's password writer.
            await self.ldap.authenticate_ldap_user(username, password)
        async with self._credential_lock:
            return await self._login_jwt_user_locked(
                web_request, (username, password, source, ip), create)

    def _check_login_request(
        self, username: str, source: str, ip: Optional[IPAddr], create: bool
    ) -> None:
        if source not in AUTH_SOURCES:
            raise self.server.error(f"Invalid 'source': {source}")
        if username in RESERVED_USERS:
            raise self.server.error(
                f"Invalid Request for user {username}")
        if username == muon_floor.PANEL_LOGIN_USER and (
            create or source != "moonraker"
            or not muon_floor.is_panel_login(self.users.get(username))
        ):
            raise self.server.error(
                "This login can only be created at the printer's panel.", 403)
        candidate = self.users.get(username) or UserInfo(username, "", source=source)
        if not self.panel_password_allows(candidate, ip):
            raise self.server.error("Panel password authentication required", 401)
        if source == "ldap":
            if create:
                raise self.server.error("Cannot Create LDAP User")
            if self.ldap is None:
                raise self.server.error(
                    "LDAP authentication not available", 401
                )

    async def _login_jwt_user_locked(
        self, web_request: WebRequest,
        credentials: Tuple[str, str, str, Optional[IPAddr]], create: bool = False
    ) -> Dict[str, Any]:
        # Keep the authenticated tuple fixed across LDAP's await, and recheck
        # the current gate before any account creation or credential mutation.
        username, password, source, ip = credentials
        self._check_login_request(username, source, ip, create)
        user_info: UserInfo
        if source == "ldap" and username not in self.users:
            create = True
        if create:
            if username in self.users:
                raise self.server.error(f"User {username} already exists")
            salt = secrets.token_bytes(32)
            hashed_pass = await self._hash_password(password, salt)
            if username in self.users:
                raise self.server.error(f"User {username} already exists")
            user_info = UserInfo(
                username=username,
                password=hashed_pass,
                salt=salt.hex(),
                source=source,
            )
            self.users[username] = user_info
            await self._sync_user(username)
            action = "user_created"
            if source == "ldap":
                # Dont notify user created
                action = "user_logged_in"
                create = False
        else:
            if username not in self.users:
                raise self.server.error(f"Unregistered User: {username}")
            user_info = self.users[username]
            auth_src = user_info.source
            if auth_src != source:
                raise self.server.error(
                    f"Moonraker cannot authenticate user '{username}', must "
                    f"specify source '{auth_src}'", 401
                )
            salt = bytes.fromhex(user_info.salt)
            hashed_pass = await self._hash_password(password, salt)
            if self.users.get(username) is not user_info:
                raise self.server.error(f"Unregistered User: {username}")
            action = "user_logged_in"
            if hashed_pass != user_info.password:
                raise self.server.error("Invalid Password")
        if not self.panel_password_allows(user_info, ip):
            raise self.server.error("Panel password authentication required", 401)
        jwt_secret_hex: Optional[str] = user_info.jwt_secret
        if jwt_secret_hex is None:
            private_key = Signer()
            jwk_id = base64url_encode(secrets.token_bytes()).decode()
            user_info.jwt_secret = private_key.hex_seed().decode()  # type: ignore
            user_info.jwk_id = jwk_id
            self.users[username] = user_info
            await self._sync_user(username)
            self.public_jwks[jwk_id] = self._generate_public_jwk(private_key)
        else:
            private_key = self._load_private_key(jwt_secret_hex)
            if user_info.jwk_id is None:
                user_info.jwk_id = base64url_encode(secrets.token_bytes()).decode()
            jwk_id = user_info.jwk_id
        token = self._generate_jwt(username, jwk_id, private_key)
        refresh_token = self._generate_jwt(
            username, jwk_id, private_key, token_type="refresh",
            exp_time=datetime.timedelta(days=self.login_timeout))
        conn = web_request.get_client_connection()
        if create:
            event_loop = self.server.get_event_loop()
            event_loop.delay_callback(
                .005, self.server.send_event,
                "authorization:user_created",
                {'username': username})
        elif conn is not None:
            conn.user_info = user_info
        return {
            'username': username,
            'token': token,
            'source': user_info.source,
            'refresh_token': refresh_token,
            'action': action
        }

    async def _delete_jwt_user(self, web_request: WebRequest) -> Dict[str, str]:
        username: str = web_request.get_str('username')
        current_user = web_request.get_current_user()
        if current_user is not None:
            curname = current_user.username
            if curname == username:
                raise self.server.error(f"Cannot delete logged in user {curname}")
        if username in RESERVED_USERS:
            raise self.server.error(
                f"Invalid Request for reserved user {username}")
        # MUON, SEC-6: removing the panel's login would remove the password.
        if username == muon_floor.PANEL_LOGIN_USER:
            raise self.server.error(
                "This login can only be removed at the printer's panel.", 403)
        user_info: Optional[UserInfo] = self.users.get(username)
        if user_info is None:
            raise self.server.error(f"No registered user: {username}")
        if user_info.jwk_id is not None:
            self.public_jwks.pop(user_info.jwk_id, None)
        del self.users[username]
        async with self.user_table as tx:
            await tx.execute(
                f"DELETE FROM {USER_TABLE} WHERE username = ?", (username,)
            )
        event_loop = self.server.get_event_loop()
        event_loop.delay_callback(
            .005, self.server.send_event,
            "authorization:user_deleted",
            {'username': username})
        return {
            "username": username,
            "action": "user_deleted"
        }

    def panel_login_set(self) -> bool:
        # Legacy admin rows have no provenance. Keep their login gate closed
        # until the owner resets the password at the panel; never promote them.
        return muon_floor.PANEL_LOGIN_USER in self.users

    def password_gates_guest(
        self, user: Optional[UserInfo], ip: Optional[IPAddr]
    ) -> bool:
        """MUON, KAN-9774: is this a signed-out guest through muon-link on a
        printer with a connection password? If asking fails, it is."""
        if (
            user is None
            or user.source != muon_floor.GATEWAY_USER_SOURCE
            or muon_floor.local_address(ip)
        ):
            return False
        level = getattr(user, "access_level", None)
        if level in SIGNED_IN_LEVELS:
            return False
        # The Bluetooth setup phone names no level, and muon_floor already
        # holds it to the setup routes until setup is complete.
        if (
            level is None
            and muon_floor.is_bluetooth_address(ip)
            and not muon_floor.setup_complete()
        ):
            return False
        try:
            return self.panel_login_set()
        except Exception:
            logging.exception("Unable to check for a connection password")
            return True

    def check_password_guest(
        self, user: Optional[UserInfo], ip: Optional[IPAddr], endpoint: str
    ) -> None:
        """Refuse one API call of a gated guest, on any transport."""
        if (
            endpoint not in PASSWORD_GUEST_CALLS
            and self.password_gates_guest(user, ip)
        ):
            raise self.server.error("Panel password authentication required", 401)

    def panel_password_allows(
        self, user: Optional[UserInfo], ip: Optional[IPAddr],
        endpoint: str = "", method: str = ""
    ) -> bool:
        """Revalidate cached credentials across a panel password change. A
        gated guest is allowed only for a named PASSWORD_GUEST_REQUESTS
        request, never as a cached session."""
        if user is None or muon_floor.local_address(ip):
            return True
        if user.source == muon_floor.GATEWAY_USER_SOURCE:
            return (
                (endpoint, method) in PASSWORD_GUEST_REQUESTS
                or not self.password_gates_guest(user, ip)
            )
        if user.username == muon_floor.PANEL_LOGIN_USER:
            return (
                muon_floor.is_panel_login(user)
                and self.users.get(user.username) is user
            )
        return not self.panel_login_set()

    def _invalidate_panel_password_sessions(self) -> None:
        for token, (ip, user, handle) in list(self.oneshot_tokens.items()):
            if not self.panel_password_allows(user, ip):
                handle.cancel()
                self.oneshot_tokens.pop(token, None)
        if self.panel_login_set():
            for ip in list(self.trusted_users):
                if not muon_floor.local_address(ip):
                    self.trusted_users.pop(ip, None)
        wsm: Optional[WebsocketManager] = self.server.lookup_component(
            "websockets", None)
        if wsm is not None:
            wsm.invalidate_panel_password_sessions()

    async def set_panel_login(self, password: Optional[str]) -> None:
        """MUON, SEC-8: create, re-key or remove the panel-managed login.

        Called only by muon_protection, for the panel. Any change logs out every
        session the old password opened: its JWT key is dropped, so the token
        no longer decodes, and the logout event closes live websockets.
        """
        # Login/logout also persist credentials. Keep those writes outside
        # this transaction so they cannot restore a superseded password.
        async with self._credential_lock:
            await self._set_panel_login_locked(password)

    async def _set_panel_login_locked(self, password: Optional[str]) -> None:
        username = muon_floor.PANEL_LOGIN_USER
        existing = self.users.get(username)
        if not password:
            if existing is None:
                return
            await self._persist_panel_login(None)
            del self.users[username]
            event = "authorization:user_deleted"
        else:
            salt = secrets.token_bytes(32)
            hashed_pass = await self._hash_password(password, salt)
            user = UserInfo(
                username=username, password=hashed_pass, salt=salt.hex(),
                groups=[muon_floor.NETWORK_ROLE, muon_floor.PANEL_LOGIN_GROUP]
            )
            await self._persist_panel_login(user)
            self.users[username] = user
            self._invalidate_panel_password_sessions()
            if existing is None:
                return
            event = "authorization:user_logged_out"
        if not password:
            self._invalidate_panel_password_sessions()
        if existing.jwk_id is not None:
            self.public_jwks.pop(existing.jwk_id, None)
        event_loop = self.server.get_event_loop()
        event_loop.delay_callback(
            .005, self.server.send_event, event, {'username': username})

    async def _persist_panel_login(self, user: Optional[UserInfo]) -> None:
        # The table context does not roll back a failed commit. Explicitly
        # discard that transaction before another write can commit it later.
        try:
            async with self.user_table as tx:
                if user is None:
                    await tx.execute(
                        f"DELETE FROM {USER_TABLE} WHERE username = ?",
                        (muon_floor.PANEL_LOGIN_USER,)
                    )
                else:
                    vals = user.as_tuple()
                    placeholders = ",".join("?" * len(vals))
                    await tx.execute(
                        f"REPLACE INTO {USER_TABLE} VALUES({placeholders})", vals
                    )
        except BaseException:
            await self.user_table.rollback()
            raise

    def _generate_jwt(self,
                      username: str,
                      jwk_id: str,
                      private_key: Signer,
                      token_type: str = "access",
                      exp_time: datetime.timedelta = JWT_EXP_TIME
                      ) -> str:
        curtime = int(time.time())
        payload = {
            'iss': self.issuer,
            'aud': "Moonraker",
            'iat': curtime,
            'exp': curtime + int(exp_time.total_seconds()),
            'username': username,
            'token_type': token_type
        }
        header = {'kid': jwk_id}
        header.update(JWT_HEADER)
        jwt_header = base64url_encode(jsonw.dumps(header))
        jwt_payload = base64url_encode(jsonw.dumps(payload))
        jwt_msg = b".".join([jwt_header, jwt_payload])
        sig = private_key.signature(jwt_msg)
        jwt_sig = base64url_encode(sig)
        return b".".join([jwt_msg, jwt_sig]).decode()

    def decode_jwt(
        self, token: str, token_type: str = "access", check_exp: bool = True
    ) -> UserInfo:
        message, sig = token.rsplit('.', maxsplit=1)
        enc_header, enc_payload = message.split('.')
        header: Dict[str, Any] = jsonw.loads(base64url_decode(enc_header))
        sig_bytes = base64url_decode(sig)

        # verify header
        if header.get('typ') != "JWT" or header.get('alg') != "EdDSA":
            raise self.server.error("Invalid JWT header")
        jwk_id: Optional[str] = header.get('kid')
        if jwk_id not in self.public_jwks:
            raise self.server.error("Invalid key ID")

        # validate signature
        public_key = self._public_key_from_jwk(self.public_jwks[jwk_id])
        public_key.verify(sig_bytes + message.encode())

        # validate claims
        payload: Dict[str, Any] = jsonw.loads(base64url_decode(enc_payload))
        if payload['token_type'] != token_type:
            raise self.server.error(
                f"JWT Token type mismatch: Expected {token_type}, "
                f"Recd: {payload['token_type']}", 401)
        if payload['iss'] != self.issuer:
            raise self.server.error("Invalid JWT Issuer", 401)
        if payload['aud'] != "Moonraker":
            raise self.server.error("Invalid JWT Audience", 401)
        if check_exp and payload['exp'] < int(time.time()):
            raise self.server.error("JWT Expired", 401)

        # get user
        user_info: Optional[UserInfo] = self.users.get(
            payload.get('username', ""), None)
        if user_info is None:
            raise self.server.error("Unknown user", 401)
        if (
            user_info.username == muon_floor.PANEL_LOGIN_USER
            and not muon_floor.is_panel_login(user_info)
        ):
            raise self.server.error("This login is not panel-managed", 401)
        return user_info

    def validate_jwt(self, token: str, ip: Optional[IPAddr] = None) -> UserInfo:
        try:
            user_info = self.decode_jwt(token)
        except Exception as e:
            if isinstance(e, self.server.error):
                raise
            raise self.server.error(
                f"Failed to decode JWT: {e}", 401
            ) from e
        if not self.panel_password_allows(user_info, ip):
            raise self.server.error("Panel password authentication required", 401)
        return user_info

    def validate_api_key(
        self, api_key: str, ip: Optional[IPAddr] = None
    ) -> UserInfo:
        if not self.enable_api_key:
            raise self.server.error("API Key authentication is disabled", 401)
        if api_key and api_key == self.api_key:
            user = self.users[API_USER]
            if not self.panel_password_allows(user, ip):
                raise self.server.error("Panel password authentication required", 401)
            return user
        raise self.server.error("Invalid API Key", 401)

    def _load_private_key(self, secret: str) -> Signer:
        try:
            key = Signer(bytes.fromhex(secret))
        except Exception:
            raise self.server.error(
                "Error decoding private key, user data may"
                " be corrupt", 500) from None
        return key

    def _generate_public_jwk(self, private_key: Signer) -> Dict[str, Any]:
        public_key = private_key.vk
        return {
            'x': base64url_encode(public_key).decode(),
            'kty': "OKP",
            'crv': "Ed25519",
            'use': "sig"
        }

    def _public_key_from_jwk(self, jwk: Dict[str, Any]) -> Verifier:
        if jwk.get('kty') != "OKP":
            raise self.server.error("Not an Octet Key Pair")
        if jwk.get('crv') != "Ed25519":
            raise self.server.error("Invalid Curve")
        if 'x' not in jwk:
            raise self.server.error("No 'x' argument in jwk")
        key = base64url_decode(jwk['x'])
        return Verifier(key.hex().encode())

    def _prune_conn_handler(self, eventtime: float) -> float:
        cur_time = time.time()
        for key, times in list(self._login_failures.items()):
            if time.monotonic() - times[-1] >= LOGIN_FAILURE_TIME:
                del self._login_failures[key]
        for ip, user_info in list(self.trusted_users.items()):
            exp_time: float = user_info['expires_at']
            if cur_time >= exp_time:
                self.trusted_users.pop(ip, None)
                logging.info(f"Trusted Connection Expired, IP: {ip}")
        for ip, fqdn_info in list(self.fqdn_cache.items()):
            exp_time = fqdn_info["expires_at"]
            if cur_time >= exp_time:
                domain: str = fqdn_info["domain"]
                self.fqdn_cache.pop(ip, None)
                logging.info(f"Cached FQDN Expired, IP: {ip}, domain: {domain}")
        return eventtime + PRUNE_CHECK_TIME

    def _oneshot_token_expire_handler(self, token):
        self.oneshot_tokens.pop(token, None)

    def get_oneshot_token(self, ip_addr: IPAddr, user: Optional[UserInfo]) -> str:
        # A gateway token is checked when it is spent, where the request is
        # known: a gated guest still needs one for discovery and the stop.
        if (
            (user is None or user.source != muon_floor.GATEWAY_USER_SOURCE)
            and not self.panel_password_allows(user, ip_addr)
        ):
            raise self.server.error("Panel password authentication required", 401)
        token = base64.b32encode(os.urandom(20)).decode()
        event_loop = self.server.get_event_loop()
        hdl = event_loop.delay_callback(
            ONESHOT_TIMEOUT, self._oneshot_token_expire_handler, token)
        self.oneshot_tokens[token] = (ip_addr, user, hdl)
        return token

    def _check_json_web_token(
        self, request: HTTPServerRequest, required: bool = True
    ) -> Optional[UserInfo]:
        auth_token: Optional[str] = request.headers.get("Authorization")
        if auth_token is None:
            auth_token = request.headers.get("X-Access-Token")
            if auth_token is None:
                qtoken = request.query_arguments.get('access_token', None)
                if qtoken is not None:
                    auth_token = qtoken[-1].decode(errors="ignore")
        elif auth_token.startswith("Bearer "):
            auth_token = auth_token[7:]
        else:
            return None
        if auth_token:
            try:
                return self.decode_jwt(auth_token, check_exp=required)
            except Exception:
                logging.exception("JWT Decode Error")
                raise HTTPError(401, "JWT Decode Error")
        return None

    async def _check_authorized_ip(self, ip: IPAddr) -> bool:
        if ip in self.trusted_ips:
            return True
        for rng in self.trusted_ranges:
            if ip in rng:
                return True
        if self.onlink_prefixes is not None and self.onlink_prefixes.contains(ip):
            return True
        if self.trusted_domains:
            if ip in self.fqdn_cache:
                fqdn: str = self.fqdn_cache[ip]["domain"]
            else:
                eventloop = self.server.get_event_loop()
                try:
                    fut = eventloop.run_in_thread(socket.getfqdn, str(ip))
                    fqdn = await asyncio.wait_for(fut, 5.0)
                except asyncio.TimeoutError:
                    logging.info("Call to socket.getfqdn() timed out")
                    return False
                else:
                    fqdn = fqdn.lower()
                    self.fqdn_cache[ip] = {
                        "expires_at": time.time() + FQDN_CACHE_TIMEOUT,
                        "domain": fqdn
                    }
            return fqdn in self.trusted_domains
        return False

    async def _check_trusted_connection(
        self, ip: Optional[IPAddr]
    ) -> Optional[UserInfo]:
        if ip is not None:
            curtime = time.time()
            exp_time = curtime + TRUSTED_CONNECTION_TIMEOUT
            if ip in self.trusted_users:
                self.trusted_users[ip]["expires_at"] = exp_time
                return self.trusted_users[ip]["user"]
            elif await self._check_authorized_ip(ip):
                logging.info(
                    f"Trusted Connection Detected, IP: {ip}")
                self.trusted_users[ip] = {
                    # MUON, SEC-3: record *what may you do* in the field
                    # Moonraker already carries for it, rather than modelling
                    # the role a second time somewhere else.  trusted_clients
                    # is loopback-only (core/M1/moonraker.core.conf.template),
                    # so a trusted connection is one from the printer's own
                    # panel.  Note the floor does not consult this -- it reads
                    # the address directly -- so a stamped role can never open
                    # a floor surface.
                    "user": UserInfo(
                        TRUSTED_USER, "", curtime,
                        groups=[muon_floor.role_for_address(ip)]
                    ),
                    "expires_at": exp_time
                }
                return self.trusted_users[ip]["user"]
        return None

    def _check_oneshot_token(
        self, token: str, cur_ip: Optional[IPAddr],
        endpoint: str = "", method: str = ""
    ) -> Optional[UserInfo]:
        if token in self.oneshot_tokens:
            ip_addr, user, hdl = self.oneshot_tokens.pop(token)
            hdl.cancel()
            if cur_ip != ip_addr:
                logging.info(f"Oneshot Token IP Mismatch: expected{ip_addr}"
                             f", Recd: {cur_ip}")
                return None
            if (muon_floor.nearby_stop_only(user)
                    and (endpoint, method) not in NEARBY_STOP_TOKEN_REQUESTS):
                raise HTTPError(403, "This token is for the emergency stop only")
            if not self.panel_password_allows(user, cur_ip, endpoint, method):
                if (user is not None and
                        user.source == muon_floor.GATEWAY_USER_SOURCE):
                    # Refused outright: falling through would serve it as an
                    # anonymous caller where auth is not required.
                    raise HTTPError(401, "Panel password authentication required")
                return None
            return user
        else:
            return None

    def check_logins_maxed(self, ip_addr: IPAddr) -> bool:
        if self.max_logins is None:
            return False
        return self.failed_logins.get(ip_addr, 0) >= self.max_logins

    def _endpoint_of(self, request: HTTPServerRequest) -> str:
        path: str = getattr(request, "path", "")
        app = self.server.lookup_component("application", None)
        return path if app is None else app.parse_endpoint(path)

    @staticmethod
    def _client_address(request: HTTPServerRequest) -> Optional[IPAddr]:
        """The address the caller is really at. ``remote_ip`` comes from a
        header, which is believed only from a proxy on this machine; from any
        other peer it is the connection's own address that counts."""
        try:
            context = request.connection.context  # type: ignore
            peer = ipaddress.ip_address(context._orig_remote_ip)
            if not muon_floor.local_address(peer):
                return peer
            return ipaddress.ip_address(request.remote_ip)  # type: ignore
        except (AttributeError, TypeError, ValueError):
            return None

    @staticmethod
    def _own_host(host: str) -> bool:
        """A Host header that names this printer: an address, or a name that
        is only ever resolved on a network of the owner's."""
        try:
            name = (urlsplit("//" + host).hostname or "").rstrip(".")
        except ValueError:
            return False
        try:
            ipaddress.ip_address(name.split("%", 1)[0])
        except ValueError:
            pass
        else:
            return True
        if name == "localhost" or name.endswith(
            (".local", ".localhost", ".ts.net", ".home.arpa")
        ):
            return True
        own = socket.gethostname().lower().rstrip(".")
        short = own.split(".", 1)[0]
        return name in (own, short, f"{short}.lan", f"{short}.home",
                        f"{short}.localdomain")

    async def _from_own_network(self, request: HTTPServerRequest) -> bool:
        """A caller on the printer's own networks, not sent by a foreign
        website."""
        ip = self._client_address(request)
        if ip is None or not await self._check_authorized_ip(ip):
            return False
        # Asked for by one of the printer's own names (a browser always says)
        host_header: Optional[str] = request.headers.get("Host")
        if host_header is not None and not self._own_host(host_header):
            return False
        origin: Optional[str] = request.headers.get("Origin")
        if origin is None:
            return True
        # The same two ways a websocket's origin is accepted
        host = urlsplit(origin).netloc.lower()
        if host and host == request.headers.get("Host", "").lower():
            return True
        return await self.check_cors(origin)

    def _nearby_estop_on(self) -> bool:
        # Off only when the file says exactly that. It is written in place, so
        # it may be empty or partly written; that is on, like a missing file.
        # This runs on the loop: only a regular file is read, and opening
        # anything else never waits
        flags = (os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
                 | getattr(os, "O_NOFOLLOW", 0))
        try:
            fd = os.open(self.nearby_estop_path, flags)
            try:
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    return True
                return os.read(fd, 64).strip() != b"off"
            finally:
                os.close(fd)
        except OSError:
            return True

    async def _nearby_request_allowed(self, request: HTTPServerRequest) -> bool:
        what = (self._endpoint_of(request), request.method)
        if what == NEARBY_STOP_REQUEST:
            return (
                await self._from_own_network(request)
                and self._nearby_estop_on()
            )
        return (
            what == NEARBY_IDENTITY_REQUEST
            and await self._from_own_network(request)
        )

    async def authenticate_request(
        self, request: HTTPServerRequest, auth_required: bool = True
    ) -> Optional[UserInfo]:
        try:
            return await self._authenticate_request(request, auth_required)
        except HTTPError as e:
            # Whatever the reason for refusing, a nearby stop goes through,
            # as nobody: a lapsed sign-in does not stand in its way either.
            # So does a nearby read of the printer's identity.
            if (e.status_code == 401
                    and await self._nearby_request_allowed(request)):
                return None
            raise

    async def _authenticate_request(
        self, request: HTTPServerRequest, auth_required: bool
    ) -> Optional[UserInfo]:
        if request.method == "OPTIONS":
            return None

        try:
            ip = ipaddress.ip_address(request.remote_ip)  # type: ignore
        except ValueError:
            logging.exception(
                f"Unable to Create IP Address {request.remote_ip}")
            ip = None

        # Check JSON Web Token against the current panel-password gate.
        jwt_user = self._check_json_web_token(request, auth_required)
        if jwt_user is not None:
            if self.panel_password_allows(jwt_user, ip):
                return jwt_user
            if auth_required:
                raise HTTPError(401, "Panel password authentication required")
            return None

        # Check oneshot access token
        ost: Optional[List[bytes]] = request.arguments.get('token', None)
        if ost is not None:
            ost_user = self._check_oneshot_token(
                ost[-1].decode(), ip, self._endpoint_of(request),
                request.method or "")
            if ost_user is not None:
                return ost_user

        # Check API Key Header
        if self.enable_api_key:
            key: Optional[str] = request.headers.get("X-Api-Key")
            if key and key == self.api_key:
                try:
                    return self.validate_api_key(key, ip)
                except self.server.error as err:
                    if auth_required:
                        raise HTTPError(err.status_code, str(err)) from err

        # If the force_logins option is enabled and at least one user is created
        # then trusted user authentication is disabled.  MUON: the panel's
        # password switches it on as well, whatever the config says, and the
        # panel itself is exempt because it has no way to sign in (MuonOS #87).
        force_logins = self.force_logins or self.panel_login_set()
        if muon_floor.login_required(force_logins, len(self.users), ip):
            if not auth_required:
                return None
            raise HTTPError(401, "Unauthorized, Force Logins Enabled")

        # Check if IP is trusted.  If this endpoint doesn't require authentication
        # then it is acceptable to return None
        trusted_user = await self._check_trusted_connection(ip)
        if trusted_user is not None:
            if not self.panel_password_allows(trusted_user, ip):
                if not auth_required:
                    return None
                raise HTTPError(401, "Unauthorized, Panel Password Enabled")
            return trusted_user
        if not auth_required:
            return None

        raise HTTPError(401, "Unauthorized")

    async def check_cors(self, origin: Optional[str]) -> bool:
        if origin is None or not self.cors_domains:
            return False
        for regex in self.cors_domains:
            match = re.match(regex, origin)
            if match is not None:
                if match.group() == origin:
                    logging.debug(f"CORS Pattern Matched, origin: {origin} "
                                  f" | pattern: {regex}")
                    return True
                else:
                    logging.debug(f"Partial Cors Match: {match.group()}")
        else:
            # Check to see if the origin contains an IP that matches a
            # current trusted connection
            match = re.search(r"^https?://([^/:]+)", origin)
            if match is not None:
                ip = match.group(1)
                try:
                    ipaddr = ipaddress.ip_address(ip)
                except ValueError:
                    pass
                else:
                    if await self._check_authorized_ip(ipaddr):
                        logging.debug(f"Cors request matched trusted IP: {ip}")
                        return True
            logging.debug(f"No CORS match for origin: {origin}\n"
                          f"Patterns: {self.cors_domains}")
        return False

    def cors_enabled(self) -> bool:
        return self.cors_domains is not None

    def get_api_key(self) -> Optional[str]:
        if not self.enable_api_key:
            return None
        return self.api_key

    def close(self) -> None:
        self.prune_timer.stop()


def load_component(config: ConfigHelper) -> Authorization:
    return Authorization(config)
