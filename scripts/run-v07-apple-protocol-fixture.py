#!/usr/bin/env python3
"""Temporary echo fixture for the DEBUG-only Swift v0.7 device probe.

Requires Xray-core v26.12.22, openssl, and either Go (to inspect its clean build
identity) or an explicitly pinned binary SHA-256. Hash pinning alone does not
verify upstream provenance. The xmc case also needs Xray-core v26.11.9
(--previous-reference-binary): v26.12.22 changed the mask's login and the
client still speaks the older one. Creates a new private directory containing
ephemeral credentials; removes those credentials when stopped. Never changes
host routes.
--protocol v09 serves SOCKS5 (password, UDP), HTTP CONNECT (Basic, plain and
TLS) and classic Shadowsocks AEAD; see docs/v09-release-evidence.md.
--protocol v010 serves mKCP and MASQUE, smoke-v010 the masks, XDRIVE and the
VLESS reverse bridge, and import-v010 the new link kinds; xicmp runs alone and
needs raw ICMP sockets. See docs/v010-release-evidence.md.
--protocol sniff-v011 serves the TUN sniffing scenario, import-v011 the import
changes since 0.10.1, and wireguard-idle WireGuard without keepAlive behind a
relay that logs each client source address. See docs/v011-release-evidence.md.
"""

import argparse
import asyncio
import base64
import copy
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import secrets
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import time
import uuid
from urllib.parse import quote, urlencode


ROOT = Path(__file__).resolve().parents[1]
REFERENCE = "cb0b20ee851d7fd68a903756b0c6ae3cd6486349"
# The release before, for the xmc case: v26.12.22 changed the mask's login, which
# the client does not speak yet (docs/xray-core-v26.12.22-migration.md).
PREVIOUS_REFERENCE = "676eaf66f8f05d4d558ee7a74b4736623d3feeb9"
VERSIONS = {REFERENCE: "v26.12.22", PREVIOUS_REFERENCE: "v26.11.9"}
V08_PROTOCOLS = ("trojan", "shadowsocks2022", "vmess")
V09_PROTOCOLS = ("socks", "http", "https", "shadowsocks-aead")
SHADOWSOCKS_AEAD_METHOD = "aes-256-gcm"
REDACTION_MARKER = "NONSECRET-V09-IMPORT-CONTROL"
# v0.10: the carriers that take the full transition set, the LAN smoke set, and
# xicmp, whose Xray-core server reads raw ICMP sockets and so runs alone.
V010_FULL = ("mkcp", "masque")
V010_SMOKE = ("xdns", "realm", "sudoku", "xmc", "header-custom", "xdrive", "vless-reverse")
V010_PRIVILEGED = ("xicmp",)
V010_PROTOCOLS = (*V010_FULL, *V010_SMOKE, *V010_PRIVILEGED)
# Case labels, "scenario:variant". The variant names the carrier each mask
# rides; docs/v010-release-evidence.md says why.
V010_LABELS = {
    "mkcp": "mkcp:vless", "masque": "masque:h3", "xdns": "xdns:mkcp", "xicmp": "xicmp:mkcp",
    "realm": "realm:mkcp", "sudoku": "sudoku:tcp", "xmc": "xmc:tcp",
    "header-custom": "header-custom:tcp", "xdrive": "xdrive:s3", "vless-reverse": "vless-reverse:bridge",
}
GROUPS = {"v08": V08_PROTOCOLS, "v09": V09_PROTOCOLS, "v010": V010_FULL, "smoke-v010": V010_SMOKE}
# v0.11 (docs/v0110-release.md): the TUN sniffing scenario, the import changes
# since 0.10.1, and WireGuard without keepAlive for the idle device restart.
V011_SNIFF, V011_IMPORT, WIREGUARD_IDLE = "sniff-v011", "import-v011", "wireguard-idle"
# The idle case's only DNS server: outside every range its rules send to the
# proxy, so the last rule blocks what reaches it.
IDLE_BLOCKED_DNS = "203.0.113.53"
V011_PROTOCOLS = (V011_SNIFF, V011_IMPORT, WIREGUARD_IDLE)
# The TUN inbound every SDK importer release from 0.7.0 to 0.10.1 wrote, on
# Apple and on Android, sniffing included. 0.11's start paths add routeOnly
# to exactly this sniffing.
IMPORTED_TUN_INBOUND = {"tag": "tun-in", "protocol": "tun", "listen": "127.0.0.1", "port": 0, "settings": {},
                        "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"],
                                     "metadataOnly": False}}
# A WireGuard device closes after five minutes without a flow (IDLE_CLOSE in
# outbound/wireguard.rs), and a TUN UDP flow lingers up to a minute after its
# last datagram (UDP_IDLE_TIMEOUT in tun.rs): seven minutes covers both.
WIREGUARD_IDLE_SECONDS = 420
# What write_fixtures leaves for serve() when the WireGuard idle case needs its
# relay, and the relay's log of client source addresses, kept after shutdown.
WIREGUARD_WATCH = "wireguard-watch.json"
WIREGUARD_SOURCES = "wireguard-sources.jsonl"
MASQUE_PATH = "/masque/{target}/{ipproto}/"
XDRIVE_TUNING = {"flushIntervalMs": 5, "pollIntervalMs": 5, "maxPollIntervalMs": 50, "sessionTtlSeconds": 30}
# Fixtures that pick their own cases name the host services those need, and
# say when they write one case, which may then take an explicit port.
SERVICES = None
SINGLE_CASE = False
# --vless-encryption: the reference binary whose `vlessenc` gives the v0.10
# VLESS cases a pair. None leaves them at "none".
VLESS_ENCRYPTION_BINARY = None


def openssl(*args):
    return subprocess.check_output(["openssl", *args], stderr=subprocess.DEVNULL)


def verify_reference(binary, expected_sha256=None, revision=REFERENCE):
    if expected_sha256:
        if hashlib.sha256(binary.read_bytes()).hexdigest() != expected_sha256:
            raise ValueError("reference binary SHA-256 does not match the expected identity")
        return
    info = subprocess.check_output(["go", "version", "-m", str(binary)], text=True)
    fields = [line.strip() for line in info.splitlines()]
    if f"build\tvcs.revision={revision}" not in fields or "build\tvcs.modified=false" not in fields:
        raise ValueError(f"{binary} must have the exact, clean {VERSIONS[revision]} build identity")


class Echo(asyncio.DatagramProtocol):
    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, address):
        if len(data) <= 2048:
            self.transport.sendto(data, address)


def dns_answer(data, probe_host):
    if not 17 <= len(data) <= 512 or data[4:12] != b"\0\1\0\0\0\0\0\0":
        return None
    offset, labels = 12, []
    try:
        while data[offset]:
            length = data[offset]
            offset += 1
            if length > 63 or offset + length >= len(data):
                return None
            labels.append(data[offset:offset + length].decode("ascii").lower())
            offset += length
        offset += 1
        query_type, query_class = struct.unpack("!HH", data[offset:offset + 4])
        end = offset + 4
    except (IndexError, UnicodeError, struct.error):
        return None
    if end != len(data):
        return None
    known = ".".join(labels) == probe_host and query_class == 1
    answer = b""
    if known and query_type in (1, 28):
        family = socket.AF_INET if query_type == 1 else socket.AF_INET6
        value = "198.51.100.7" if query_type == 1 else "2001:db8::7"
        packed = socket.inet_pton(family, value)
        answer = b"\xc0\x0c" + struct.pack("!HHIH", query_type, 1, 5, len(packed)) + packed
    flags = 0x8180 if known else 0x8183
    header = data[:2] + struct.pack("!HHHHH", flags, 1, int(bool(answer)), 0, 0)
    return header + data[12:end] + answer


class DNS(Echo):
    def __init__(self, probe_host="v07-probe.test"):
        self.probe_host = probe_host

    def datagram_received(self, data, address):
        response = dns_answer(data, self.probe_host)
        if response is not None:
            self.transport.sendto(response, address)


async def tcp_dns(reader, writer, probe_host, query_limit=64):
    # HTTP CONNECT has no UDP relay, so its client fixture resolves over
    # tcp:// through the proxy. Same answers as the UDP listener, RFC 1035
    # length framing, bounded per connection.
    try:
        for _ in range(query_limit):
            try:
                prefix = await asyncio.wait_for(reader.readexactly(2), 10)
            except asyncio.IncompleteReadError:
                break
            query = await asyncio.wait_for(reader.readexactly(struct.unpack("!H", prefix)[0]), 10)
            response = dns_answer(query, probe_host)
            if response is None:
                break
            writer.write(struct.pack("!H", len(response)) + response)
            await asyncio.wait_for(writer.drain(), 10)
    except (TimeoutError, ConnectionError, asyncio.IncompleteReadError):
        pass
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except ConnectionError:
            pass


async def tcp_echo(reader, writer, byte_limit=1024 * 1024):
    try:
        remaining = byte_limit
        while remaining:
            data = await asyncio.wait_for(reader.read(min(8192, remaining)), 10)
            if not data:
                break
            remaining -= len(data)
            writer.write(data)
            await asyncio.wait_for(writer.drain(), 10)
    except (TimeoutError, ConnectionError):
        pass
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except ConnectionError:
            pass


def reserve_udp(bind):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind((bind, 0))
        return sock.getsockname()[1]


def loopback_outbound():
    # Backends bind IPv4 loopback. Darwin's automatic dual-stack UDP port
    # allocation can overlap an IPv4 listener; replies then reach that listener
    # instead of Xray (#56). Keep both ends in the same address family.
    return {"tag": "echo", "protocol": "freedom", "sendThrough": "127.0.0.1", "settings": {
        "redirect": "127.0.0.1:0", "finalRules": [{"action": "allow", "ip": ["127.0.0.0/8"]}]}}


def write_fixtures(root, bind, tcp_port, udp_port, dns_port, protocol="both", port=None, mode="smoke", probe_host="v07-probe.test", direct_targets=False, services=None):
    if protocol == V011_SNIFF:
        return write_sniff_fixtures(root, bind, tcp_port, udp_port, dns_port, mode, probe_host)
    idle = protocol == WIREGUARD_IDLE
    if idle:
        if direct_targets:
            raise ValueError("the WireGuard idle case takes no direct targets")
        protocol = "wireguard"
    if direct_targets and protocol not in ("both", "wireguard", "hysteria2"):
        raise ValueError("direct targets require WireGuard or Hysteria")
    if protocol in (*GROUPS, "import-v010", V011_IMPORT, *V08_PROTOCOLS, *V09_PROTOCOLS, *V010_PROTOCOLS):
        return write_client_fixtures(root, bind, tcp_port, udp_port, dns_port, protocol, port, mode, probe_host,
                                     services)
    def save(name, value):
        (root / name).write_text(json.dumps(value, indent=2) + "\n")

    def key(name, public=False):
        der = openssl("pkey", "-in", str(root / f"{name}-wg.pem"),
                      *(["-pubout"] if public else []), "-outform", "DER")
        return base64.b64encode(der[-32:]).decode()

    for name in ("server", "client"):
        openssl("genpkey", "-algorithm", "X25519", "-out", str(root / f"{name}-wg.pem"))
    openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
            "-nodes", "-days", "1", "-subj", "/CN=v07-probe.test",
            "-keyout", str(root / "tls.key"), "-out", str(root / "tls.crt"))
    pin = hashlib.sha256(openssl("x509", "-in", str(root / "tls.crt"), "-outform", "DER")).hexdigest()
    auth = secrets.token_urlsafe(32)
    psk = base64.b64encode(secrets.token_bytes(32)).decode()
    wg_port, hy_port = reserve_udp(bind), reserve_udp(bind)
    while hy_port == wg_port:
        hy_port = reserve_udp(bind)
    if port is not None:
        if protocol == "wireguard":
            wg_port = port
        else:
            hy_port = port
    save("server.json", {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {"listen": bind, "port": wg_port, "protocol": "wireguard", "settings": {
                "secretKey": key("server"), "address": ["10.44.0.1/32", "fd44::1/128"],
                "mtu": 1420, "peers": [{"publicKey": key("client", True), "preSharedKey": psk,
                                       "allowedIPs": ["10.44.0.2/32", "fd44::2/128"]}]}},
            {"listen": bind, "port": hy_port, "protocol": "hysteria",
             "settings": {"version": 2, "users": [{"auth": auth}]}, "streamSettings": {
                 "network": "hysteria", "security": "tls", "hysteriaSettings": {"version": 2},
                 "tlsSettings": {"alpn": ["h3"], "certificates": [{
                     "certificateFile": str(root / "tls.crt"), "keyFile": str(root / "tls.key")} ]}}},
        ],
        "outbounds": [
            {"tag": "blocked", "protocol": "blackhole"},
            loopback_outbound(),
        ],
        "routing": {"rules": [{"type": "field", "ip": ["198.51.100.0/24", "2001:db8::/32"],
                                 "outboundTag": "echo"}]},
    })
    if protocol != "both":
        server = json.loads((root / "server.json").read_text())
        server["inbounds"] = [server["inbounds"][0 if protocol == "wireguard" else 1]]
        save("server.json", server)
    if idle:
        # The reference server listens on loopback behind the relay serve()
        # starts on the address the device dials.
        server = json.loads((root / "server.json").read_text())
        inner = wg_port
        while inner == wg_port:
            inner = reserve_udp("127.0.0.1")
        server["inbounds"][0].update(listen="127.0.0.1", port=inner)
        save("server.json", server)
        save(WIREGUARD_WATCH, {"listen": bind, "port": wg_port, "upstream": inner})
    if direct_targets:
        # Preserve #60's IPv4 binding for redirect mode only. Direct IPv6
        # targets need automatic source-family selection, without redirect.
        server = json.loads((root / "server.json").read_text())
        echo = next(outbound for outbound in server["outbounds"] if outbound["tag"] == "echo")
        echo.pop("sendThrough", None)
        echo["settings"].pop("redirect")
        echo["settings"]["finalRules"] = [{"action": "allow", "ip": [
            "198.51.100.7/32", "198.51.100.53/32", "2001:db8::7/128"]}]
        save("server.json", server)
    common = {
        "inbounds": [{"tag": "tun-in", "protocol": "tun"}],
        "dns": {"servers": [f"198.51.100.53:{dns_port}"]},
        "routing": {"domainStrategy": "AsIs", "rules": [
            {"type": "field", "domain": [f"full:{probe_host}"], "outboundTag": "proxy"},
            {"type": "field", "ip": ["198.51.100.0/24", "2001:db8::/32"], "outboundTag": "proxy"},
        ]},
    }
    wg = {"tag": "proxy", "protocol": "wireguard", "settings": {
        "secretKey": key("client"), "address": ["10.44.0.2/32", "fd44::2/128"], "mtu": 1420,
        "peers": [{"publicKey": key("server", True), "preSharedKey": psk,
                   "endpoint": f"{bind}:{wg_port}", "allowedIPs": ["198.51.100.0/24", "2001:db8::/32"],
                   "keepAlive": 1}],
    }}
    hy = {"tag": "proxy", "protocol": "hysteria", "settings": {
        "version": 2, "address": bind, "port": hy_port}, "streamSettings": {
            "network": "hysteria", "security": "tls", "tlsSettings": {
                "serverName": "v07-probe.test", "alpn": ["h3"], "pinnedPeerCertSha256": pin},
            "hysteriaSettings": {"version": 2, "auth": auth},
        }}
    wg_text = (
        f'[Interface]\nPrivateKey = {key("client")}\nAddress = 10.44.0.2/32, fd44::2/128\n'
        f'DNS = 198.51.100.53\nMTU = 1420\n[Peer]\nPublicKey = {key("server", True)}\n'
        f'PresharedKey = {psk}\nEndpoint = {bind}:{wg_port}\n'
        'AllowedIPs = 198.51.100.0/24, 2001:db8::/32\nPersistentKeepalive = 1\n'
    )
    outbounds = []
    if idle:
        # keepAlive keeps a device open, so the idle case has none. Nothing but
        # the probe's own traffic may reach the device while it idles: every
        # other flow is blocked. The probe name is answered from hosts, so a
        # lookup of it, from the probe or from anything else on the phone,
        # opens no WireGuard flow. Any other lookup goes to the only server, as
        # in Xray-core whatever skipFallback would say, and that address only
        # the last rule matches. The case's routed-dns therefore never routes a
        # query through WireGuard; the keepAlive case's does.
        del wg["settings"]["peers"][0]["keepAlive"]
        wg_text = wg_text.replace("PersistentKeepalive = 1\n", "")
        common["dns"] = {"hosts": {probe_host: ["198.51.100.7", "2001:db8::7"]},
                         "servers": [{"address": IDLE_BLOCKED_DNS, "port": 53}]}
        common["routing"]["rules"].append({"type": "field", "network": "tcp,udp", "outboundTag": "block"})
        outbounds = [{"tag": "block", "protocol": "blackhole"}]
    profiles = [("wireguard", wg, wg_text),
                ("hysteria2", hy, f"hy2://{auth}@{bind}:{hy_port}?sni=v07-probe.test")]
    if protocol != "both":
        profiles = [profile for profile in profiles if profile[0] == protocol]
    cases = [{"format": fmt, "text": text, "serverAddress": bind,
              "configJSON": json.dumps({**common, "outbounds": [outbound, *outbounds]})}
             for fmt, outbound, text in profiles]
    if idle:
        cases[0].update(label="wireguard:idle", idleRestartSeconds=WIREGUARD_IDLE_SECONDS)
    save("v07-probe.json", {"cases": cases, "tcpPort": tcp_port, "udpPort": udp_port, "mode": mode, "probeHost": probe_host})


def invalid_imports(selected):
    """Malformed links that must be rejected without echoing the marker."""
    marker = REDACTION_MARKER
    rows = {
        # Empty host literal.
        "socks": ("socks", f"socks5://v09-user:{marker}@[]:1080"),
        # Share links carry no query; dropping one could silently lose TLS policy.
        "http": ("http", f"https://v09-user:{marker}@127.0.0.1:443?sni=v09-probe.test"),
        # Stream ciphers stay rejected, as upstream. Plain userinfo keeps the
        # marker literal, so an error echoing the raw link is caught too.
        "shadowsocks-aead": ("shadowsocks2022", f"ss://rc4-md5:{marker}@127.0.0.1:8388"),
    }
    families = {"https": "http"}
    wanted = dict.fromkeys(families.get(fmt, fmt) for fmt in selected if fmt in V09_PROTOCOLS)
    return [{"scenario": name, "format": rows[name][0], "text": rows[name][1]} for name in wanted]


def reserve_carrier(bind, ports):
    """A port free for both TCP and UDP on ``bind`` that no case took yet."""
    while True:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind((bind, 0))
            candidate = sock.getsockname()[1]
        if candidate in ports:
            continue
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                udp.bind((bind, candidate))
        except OSError:
            # Free for TCP, taken for UDP by another process: try the next.
            continue
        ports.add(candidate)
        return candidate


def v010_case(fmt, bind, carrier_port, reserve, pin, certificates, services):
    """Server inbounds and client outbounds of one v0.10 case.

    Returns ``inbounds``, ``outbounds`` (the first is tagged ``proxy``) and,
    for the reverse bridge, routing rules that go before the fixture's own on
    either side. No v0.10 case has a share link: the harnesses take the
    canonical JSON, as they do for WireGuard on Android.
    """
    user = str(uuid.uuid4())
    # "none" unless --vless-encryption: the core, as Xray-core, refuses VLESS
    # without TLS or encryption toward a public address, where the WAN runs
    # and the Linux host of xicmp's server are.
    decryption, encryption = vlessenc(VLESS_ENCRYPTION_BINARY) if VLESS_ENCRYPTION_BINARY else ("none", "none")

    def vless_inbound(stream, port=carrier_port, client=None, tag=None):
        inbound = {"listen": bind, "port": port, "protocol": "vless", "settings": {
            "clients": [client or {"id": user}], "decryption": decryption}, "streamSettings": stream}
        return {**inbound, "tag": tag} if tag else inbound

    def vless_outbound(stream, port=carrier_port, tag="proxy", **settings):
        # The flat form: the Apple probe reads the carrier port from it.
        return {"tag": tag, "protocol": "vless", "settings": {
            "address": bind, "port": port, "id": user, "encryption": encryption, **settings},
            "streamSettings": stream}

    def masked(network, kind, client, server=None):
        """The same carrier on both sides under one mask, each with its settings."""
        masks = lambda settings: {"network": network, "finalmask": {kind: [settings]}}
        return {"inbounds": [vless_inbound(masks(server or client))], "outbounds": [vless_outbound(masks(client))]}

    if fmt == "mkcp":
        return {"inbounds": [vless_inbound({"network": "kcp"})], "outbounds": [vless_outbound({"network": "kcp"})]}
    if fmt == "masque":
        name, password = "v010-" + secrets.token_hex(6), secrets.token_urlsafe(24)
        return {"inbounds": [{"listen": bind, "port": carrier_port, "protocol": "masque", "settings": {
                    "users": [{"email": name, "pass": password}], "address": ["10.77.0.1/24", "fd77::1/64"]},
                    "streamSettings": {"network": "masque", "security": "tls", "tlsSettings": {
                        "alpn": ["h3"], "certificates": certificates}, "masqueSettings": {"path": MASQUE_PATH}}}],
                "outbounds": [{"tag": "proxy", "protocol": "masque", "settings": {"address": bind, "port": carrier_port},
                    "streamSettings": {"network": "masque", "security": "tls", "tlsSettings": {
                        "serverName": "v08-probe.test", "alpn": ["h3"], "pinnedPeerCertSha256": pin},
                        "masqueSettings": {"path": MASQUE_PATH, "user": name, "pass": password}}}],
                # The tunnel's stack carries 1280-byte packets and does not
                # fragment: the largest datagram of each family that fits.
                "udpPayloadBytes": [1252, 1232]}
    if fmt == "xdns":
        # The inbound answers as the zone's own DNS server, so the client's
        # "resolver" is the inbound itself: no recursive resolver on a LAN.
        zone = {"names": ["t.v010-probe.test"], "edns0": 4096}
        return masked("kcp", "udp",
                      {"type": "xdns", "settings": {"domains": [{**zone, "types": [1, 5, 16, 28]}],
                                                    "resolvers": [{"addrs": [f"{bind}:{carrier_port}"]}]}},
                      {"type": "xdns", "settings": {"domains": [zone]}})
    if fmt == "xicmp":
        # Datagram ICMP sockets on the device; Xray-core's server reads raw ones.
        return masked("kcp", "udp", {"type": "xicmp", "settings": {"dgram": True, "ips": [bind]}},
                      {"type": "xicmp", "settings": {"dgram": False}})
    if fmt == "realm":
        realm = {"type": "realm", "settings": {"url": services["realm"]["url"],
                                                "stunServers": [services["realm"]["stun"]], "ipMode": "v4"}}
        built = masked("kcp", "udp", realm)
        # A port nothing listens on: the client reaches the server only at the
        # address the rendezvous introduces, never at the outbound's own.
        built["outbounds"][0]["settings"]["port"] = reserve()
        return built
    if fmt == "sudoku":
        return masked("raw", "tcp", {"type": "sudoku", "settings": {
            "password": secrets.token_urlsafe(24), "customTables": ["xppvvvvx", "vvxpvxpv"],
            "paddingMin": 5, "paddingMax": 25}})
    if fmt == "xmc":
        # Synthetic profiles: the mask compares them, nothing signs them.
        profiles = [{"username": name, "uuid": str(uuid.uuid4()),
                     "texturesValue": f"synthetic-textures-of-{name}",
                     "texturesSignature": f"synthetic-signature-of-{name}"} for name in ("Steve", "Alex_2")]
        return masked("raw", "tcp", {"type": "xmc", "settings": {
            "hostname": "mc.v010-probe.test", "password": secrets.token_urlsafe(24), "profiles": profiles}})
    if fmt == "header-custom":
        # Two rounds; each side reads its own address, so the port the client
        # dialed is the port the server listens on.
        handshake = lambda port: {"type": "header-custom", "settings": {
            "clients": [[{"type": "str", "packet": "HELLO"}, {"rand": 8, "randRange": "65-90", "capture": "nonce"},
                         {"transform": {"op": "be16", "args": [{"metadata": port}]}}],
                        [{"delay": "10-20", "transform": {"op": "le32", "args": [{"u64": 123456}]}}]],
            "servers": [[{"reuse": "nonce"}, {"type": "str", "packet": "OK"}]]}}
        return masked("raw", "tcp", handshake("remote_port"), handshake("local_port"))
    if fmt == "xdrive":
        # Both ends meet in the stand-in's bucket on the fixture host; neither
        # connects to the other, and the inbound's port binds no socket.
        storage = services["xdrive"]
        stream = {"network": "xdrive", "xdriveSettings": {
            **XDRIVE_TUNING, "service": "s3", "remoteFolder": "sessions/fixture",
            "secrets": [storage["access"], storage["secret"]],
            "s3": {"endpoint": storage["endpoint"], "region": storage["region"], "bucket": storage["bucket"],
                   "pathStyle": True}}}
        inbound = vless_inbound(stream)
        inbound["settings"]["decryption"] = storage["decryption"]
        outbound = vless_outbound(stream, encryption=storage["encryption"])
        outbound["mux"] = {"enabled": True, "concurrency": 8, "xudpConcurrency": 8, "xudpProxyUDP443": "allow"}
        return {"inbounds": [inbound], "outbounds": [outbound]}
    if fmt == "vless-reverse":
        # The device is the bridge. Its own probe traffic enters the portal as
        # an ordinary VLESS client ("proxy"), comes back down the reverse
        # tunnel and leaves through the device's freedom, which the redirect
        # points at the fixture's echo and DNS listeners on the LAN address.
        entry_port, entry_user = reserve(), str(uuid.uuid4())
        raw = {"network": "raw"}
        return {"inbounds": [vless_inbound(raw, tag="reverse-portal", client={"id": user, "reverse": {"tag": "r-out"}}),
                             vless_inbound(raw, port=entry_port, tag="reverse-entry", client={"id": entry_user})],
                "serverRules": [{"type": "field", "inboundTag": ["reverse-entry"], "outboundTag": "r-out"}],
                "outbounds": [vless_outbound(raw, port=entry_port, id=entry_user),
                              vless_outbound(raw, tag="portal", email="bridge@v010-probe.test",
                                             reverse={"tag": "from-portal"}),
                              {"tag": "home", "protocol": "freedom", "settings": {
                                  "redirect": f"{bind}:0", "finalRules": [{"action": "allow", "ip": [bind]}]}}],
                "clientRules": [{"type": "field", "inboundTag": ["from-portal"], "outboundTag": "home"}],
                # The bridge opens its first tunnel two seconds after it starts.
                "settleSeconds": 5}
    raise ValueError(f"unsupported client fixture protocol: {fmt}")


def link_imports(bind, pin):
    """One link of each kind profile import gained since 0.9.0.

    Nothing dials them: the harnesses import each and compare the server
    address. The fresh credentials belong to no server.
    """
    user, name = str(uuid.uuid4()), "v010-probe.test"
    query = lambda **fields: urlencode(fields, quote_via=quote)
    rows = [
        # TLS over WebSocket, which the SDK importers read since 0.10.
        ("vless-link", "vless", f"vless://{user}@{bind}:443?" + query(
            type="ws", security="tls", sni=name, host=name, path="/device-check")),
        # Remnawave's Trojan gRPC link always names its mode; "pcs" pins the leaf.
        ("trojan-link", "trojan", f"trojan://{secrets.token_urlsafe(24)}@{bind}:443?" + query(
            type="grpc", security="tls", sni=name, serviceName="device-check", mode="gun", pcs=pin)),
        ("vmess-link", "vmess", f"vmess://{user}@{bind}:443?" + query(
            type="ws", security="tls", sni=name, host=name, path="/device-check", encryption="auto")),
        # A pin lets a link reach a server with a self-signed certificate.
        ("hysteria2-link", "hysteria2", f"hy2://{secrets.token_urlsafe(24)}@{bind}:443?" + query(
            sni=name, pinSHA256=pin)),
    ]
    return [{"transition": transition, "format": fmt, "text": text, "serverAddress": bind}
            for transition, fmt, text in rows]


def invalid_link_imports():
    """A malformed link of each v0.10 kind; none may echo the marker."""
    marker, user = REDACTION_MARKER, "11111111-1111-4111-8111-111111111111"
    rows = [
        # Certificate checks cannot be turned off from a link.
        ("vless-link", "vless", f"vless://{user}@127.0.0.1:443?type=ws&security=tls&allowInsecure=1&path=%2F{marker}"),
        ("trojan-link", "trojan", f"trojan://{marker}@127.0.0.1:443?type=grpc&security=tls&mode=stream"),
        # TLS cannot send an empty ALPN.
        ("vmess-link", "vmess", f"vmess://{user}@127.0.0.1:443?type=ws&security=tls&alpn=&path=%2F{marker}"),
        # "insecure" needs a pin next to it.
        ("hysteria2-link", "hysteria2", f"hy2://{marker}@127.0.0.1:443?sni=v010-probe.test&insecure=1"),
    ]
    return [{"scenario": scenario, "format": fmt, "text": text} for scenario, fmt, text in rows]


def remnawave_profile(case):
    """The case as a Remnawave XRAY_JSON profile: the panel's own root label
    and object, and the TLS field it writes, which 0.9.0 refused to parse."""
    config = json.loads(case["configJSON"])
    config = {"remarks": "v0.10 device fixture", "meta": {"serverDescription": "device fixture"}, **config}
    config["outbounds"][0]["streamSettings"]["tlsSettings"]["enableSessionResumption"] = False
    return {"format": "config", "label": "remnawave-json", "udp": True,
            "serverAddress": case["serverAddress"], "configJSON": json.dumps(config)}


def sniff_payloads(probe_host):
    """The first bytes of each sniffing probe, for a name under the probe host:
    an HTTP/1.1 request naming it in Host, or the ClientHello Python's TLS
    stack sends with it as the server name."""
    def http(name):
        return (f"GET / HTTP/1.1\r\nHost: {name}.{probe_host}\r\nUser-Agent: xray-device-probe\r\n"
                "Accept: */*\r\n\r\n").encode()

    def hello(name):
        incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        session = ssl.create_default_context().wrap_bio(incoming, outgoing, server_hostname=f"{name}.{probe_host}")
        try:
            session.do_handshake()
        except ssl.SSLWantReadError:
            pass
        return outgoing.read()

    return http, hello


def write_sniff_fixtures(root, bind, tcp_port, udp_port, dns_port, mode, probe_host):
    """The TUN sniffing scenario of docs/v0110-release.md: three client cases
    over one plain VLESS server, each with the importers' TUN inbound and its
    own sniffing, and the probes each must pass.

    The server echoes the synthetic ranges and the one name ``byname.<probe>``
    and refuses everything else, so a flow the client dials by a decoy name or
    by an address outside the ranges is refused there. The client's own rules
    refuse what its routing should not carry. No case resolves a name: every
    probe connects to an address and sends a name in its first bytes. Each
    still names the fixture's DNS server, as an importer's profile does: the
    Apple tunnel provider refuses to start a profile without DNS servers.
    """
    user, carrier = str(uuid.uuid4()), reserve_carrier(bind, set())
    name = lambda label: f"{label}.{probe_host}"
    http, hello = sniff_payloads(probe_host)
    probe = lambda transition, host, payload, expect: {
        "transition": transition, "host": host, "payload": base64.b64encode(payload).decode(), "expect": expect}
    rest = {"type": "field", "network": "tcp,udp", "outboundTag": "block"}
    by_address = [{"type": "field", "domain": [f"full:{name('routed')}"], "outboundTag": "proxy"},
                  {"type": "field", "domain": [f"full:{name('refused')}"], "outboundTag": "block"},
                  {"type": "field", "ip": ["198.51.100.7", "2001:db8::7"], "outboundTag": "proxy"}, rest]
    scenario = [
        ("sniff:route-only", {"routeOnly": True}, by_address, [
            probe("http-host-route", "198.51.100.8", http("routed"), "echo"),
            probe("tls-sni-route", "2001:db8::8", hello("routed"), "echo"),
            probe("domain-rule-refusal", "198.51.100.7", http("refused"), "refused"),
            probe("decoy-sni-address", "198.51.100.7", hello("decoy"), "echo")]),
        # Exactly what the importers saved: only the start path's migration
        # keeps the decoy on its address.
        ("sniff:imported", {}, by_address, [
            probe("saved-profile-migration", "198.51.100.7", hello("decoy"), "echo")]),
        ("sniff:name-dial", {"routeOnly": False},
         [{"type": "field", "domain": [f"full:{name('byname')}"], "outboundTag": "proxy"}, rest], [
             probe("sniffed-name-dial", "203.0.113.7", http("byname"), "echo")]),
    ]
    proxy = {"tag": "proxy", "protocol": "vless", "settings": {
        "address": bind, "port": carrier, "id": user, "encryption": "none"}, "streamSettings": {"network": "raw"}}
    cases = []
    for label, extra, rules, probes in scenario:
        inbound = copy.deepcopy(IMPORTED_TUN_INBOUND)
        inbound["sniffing"].update(extra)
        config = {"inbounds": [inbound], "outbounds": [proxy, {"tag": "block", "protocol": "blackhole"}],
                  "dns": {"servers": [f"198.51.100.53:{dns_port}"]},
                  "routing": {"domainStrategy": "AsIs", "rules": rules}}
        cases.append({"format": "config", "label": label, "serverAddress": bind, "configJSON": json.dumps(config),
                      "sniffProbes": probes})
    server = {"log": {"loglevel": "warning"},
              "inbounds": [{"listen": bind, "port": carrier, "protocol": "vless", "settings": {
                  "clients": [{"id": user}], "decryption": "none"}, "streamSettings": {"network": "raw"}}],
              "outbounds": [{"tag": "blocked", "protocol": "blackhole"}, loopback_outbound()],
              "routing": {"rules": [{"type": "field", "domain": [f"full:{name('byname')}"], "outboundTag": "echo"},
                                    {"type": "field", "ip": ["198.51.100.0/24", "2001:db8::/32"],
                                     "outboundTag": "echo"}]}}
    envelope = {"cases": cases, "tcpPort": tcp_port, "udpPort": udp_port, "mode": mode, "probeHost": probe_host}
    (root / "server.json").write_text(json.dumps(server, indent=2) + "\n")
    (root / "v07-probe.json").write_text(json.dumps(envelope, indent=2) + "\n")


def subscription_profile(case):
    """The case as a full Xray JSON subscription: root objects and fields that
    Xray-core accepts and that change nothing here, which 0.10.1 refused."""
    config = json.loads(case["configJSON"])
    config = {"stats": {}, "api": {"tag": "api", "services": ["StatsService"]}, "metrics": {"tag": "metrics"},
              **config}
    config["routing"]["domainMatcher"] = "hybrid"
    config["outbounds"][0]["streamSettings"]["tlsSettings"]["minVersion"] = "1.2"
    return {"format": "config", "label": "xray-json-subscription", "udp": True,
            "serverAddress": case["serverAddress"], "configJSON": json.dumps(config)}


def vmess_plain_imports(bind):
    """The vmess:// link V2Board writes: base64 JSON for WebSocket without TLS
    that still carries ``fp``, which 0.10.1 refused. Nothing dials it."""
    link = {"v": "2", "ps": "device fixture", "add": bind, "port": "80", "id": str(uuid.uuid4()), "aid": "0",
            "scy": "auto", "net": "ws", "type": "none", "host": "v011-probe.test", "path": "/device-check",
            "tls": "", "sni": "", "alpn": "", "fp": "chrome"}
    text = "vmess://" + base64.b64encode(json.dumps(link).encode()).decode()
    return [{"transition": "vmess-link-plain", "format": "vmess", "text": text, "serverAddress": bind}]


def invalid_v011_imports():
    """The malformed links of v0.10 and a plain VMess one whose user id is the
    marker; none may echo it."""
    plain = (f"vmess://{REDACTION_MARKER}@127.0.0.1:80?type=ws&security=none&fp=chrome&path=%2Fdevice-check")
    return [*invalid_link_imports(), {"scenario": "vmess-link-plain", "format": "vmess", "text": plain}]


def write_client_fixtures(root, bind, tcp_port, udp_port, dns_port, protocol, port, mode, probe_host, services=None):
    """New client fixtures retain the existing device harness envelope.

    v0.9 cases carry a scenario-prefixed label (``scenario:variant``) and a
    ``udp`` expectation: HTTP CONNECT has no UDP relay, so its UDP checks are
    fail-closed negative controls and its DNS resolves over TCP. v0.10 cases
    have a label and canonical JSON but no ``text``: none has a share link.
    """
    openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
            "-nodes", "-days", "1", "-subj", "/CN=v08-probe.test",
            "-keyout", str(root / "tls.key"), "-out", str(root / "tls.crt"))
    pin = hashlib.sha256(openssl("x509", "-in", str(root / "tls.crt"), "-outform", "DER")).hexdigest()
    # import-v010 runs one Trojan server, reached with a Remnawave profile;
    # import-v011 the same server, reached with a full subscription.
    selected = ("trojan",) if protocol in ("import-v010", V011_IMPORT) else GROUPS.get(protocol, (protocol,))
    certificates = [{"certificateFile": str(root / "tls.crt"), "keyFile": str(root / "tls.key")}]
    inbounds, cases, ports, server_rules = [], [], set(), []
    proxied = [{"type": "field", "domain": [f"full:{probe_host}"], "outboundTag": "proxy"},
               {"type": "field", "ip": ["198.51.100.0/24", "2001:db8::/32"], "outboundTag": "proxy"}]
    for fmt in selected:
        if port is None:
            carrier_port = reserve_carrier(bind, ports)
        else:
            carrier_port = port
        ports.add(carrier_port)
        if fmt in V010_PROTOCOLS:
            built = v010_case(fmt, bind, carrier_port, lambda: reserve_carrier(bind, ports), pin, certificates,
                              services or {})
            inbounds.extend(built["inbounds"])
            server_rules.extend(built.get("serverRules", []))
            config = {"inbounds": [{"tag": "tun-in", "protocol": "tun"}],
                      "dns": {"servers": [f"198.51.100.53:{dns_port}"]},
                      "routing": {"domainStrategy": "AsIs", "rules": [*built.get("clientRules", []), *proxied]},
                      "outbounds": built["outbounds"]}
            case = {"format": "config", "label": V010_LABELS[fmt], "udp": True, "serverAddress": bind,
                    "configJSON": json.dumps(config)}
            for option in ("settleSeconds", "udpPayloadBytes"):
                if option in built:
                    case[option] = built[option]
            cases.append(case)
            continue
        settings = {"address": bind, "port": carrier_port}
        stream = {"network": "raw"}
        server_stream = {"network": "raw"}
        label, import_format, udp_expected = None, fmt, True
        dns_server = f"198.51.100.53:{dns_port}"
        if fmt == "trojan":
            password = secrets.token_urlsafe(32)
            name = "trojan"
            settings["password"] = password
            server_settings = {"clients": [{"password": password}]}
            stream.update(security="tls", tlsSettings={"serverName": "v08-probe.test", "pinnedPeerCertSha256": pin})
            server_stream.update(security="tls", tlsSettings={"certificates": certificates})
            text = f"trojan://{password}@{bind}:{carrier_port}?sni=v08-probe.test"
        elif fmt == "shadowsocks2022":
            password = base64.b64encode(secrets.token_bytes(32)).decode()
            name = "shadowsocks"
            settings.update(method="2022-blake3-chacha20-poly1305", password=password)
            server_settings = {"method": settings["method"], "password": password, "network": "tcp,udp"}
            text = f"ss://{settings['method']}:{quote(password, safe='')}@{bind}:{carrier_port}"
        elif fmt == "vmess":
            user = str(uuid.uuid4())
            name = "vmess"
            settings.update(id=user, security="auto", alterId=0)
            server_settings = {"clients": [{"id": user}]}
            text = "vmess://" + base64.b64encode(json.dumps({"v": "2", "ps": "device fixture", "add": bind, "port": str(carrier_port), "id": user, "aid": "0", "net": "tcp", "tls": "", "scy": "auto"}).encode()).decode()
        elif fmt == "socks":
            user, password = "v09-" + secrets.token_hex(6), secrets.token_urlsafe(32)
            name, label = "socks", "socks:password"
            settings.update({"user": user, "pass": password})
            # Xray answers UDP ASSOCIATE with "ip"; its default is loopback.
            server_settings = {"auth": "password", "accounts": [{"user": user, "pass": password}],
                               "udp": True, "ip": bind}
            text = f"socks5://{quote(user, safe='')}:{quote(password, safe='')}@{bind}:{carrier_port}"
        elif fmt in ("http", "https"):
            user, password = "v09-" + secrets.token_hex(6), secrets.token_urlsafe(32)
            name, import_format, udp_expected = "http", "http", False
            label = "http:tls" if fmt == "https" else "http:plain"
            settings.update({"user": user, "pass": password})
            server_settings = {"accounts": [{"user": user, "pass": password}]}
            if fmt == "https":
                stream.update(security="tls", tlsSettings={
                    "serverName": "v08-probe.test", "alpn": ["http/1.1"], "pinnedPeerCertSha256": pin})
                server_stream.update(security="tls", tlsSettings={
                    "alpn": ["http/1.1"], "certificates": certificates})
            text = f"{fmt}://{quote(user, safe='')}:{quote(password, safe='')}@{bind}:{carrier_port}"
            dns_server = f"tcp://198.51.100.53:{dns_port}"
        elif fmt == "shadowsocks-aead":
            method, password = SHADOWSOCKS_AEAD_METHOD, secrets.token_urlsafe(24)
            name, import_format = "shadowsocks", "shadowsocks2022"
            label = f"shadowsocks-aead:{method}"
            settings.update(method=method, password=password)
            server_settings = {"method": method, "password": password, "network": "tcp,udp"}
            text = sip002(method, password, bind, carrier_port)
        else:
            raise ValueError(f"unsupported client fixture protocol: {fmt}")
        inbounds.append({"listen": bind, "port": carrier_port, "protocol": name, "settings": server_settings, "streamSettings": server_stream})
        config = {
            "inbounds": [{"tag": "tun-in", "protocol": "tun"}],
            "dns": {"servers": [dns_server]},
            "routing": {"domainStrategy": "AsIs", "rules": [
                {"type": "field", "domain": [f"full:{probe_host}"], "outboundTag": "proxy"},
                {"type": "field", "ip": ["198.51.100.0/24", "2001:db8::/32"], "outboundTag": "proxy"}]},
            "outbounds": [{"tag": "proxy", "protocol": name, "settings": settings, "streamSettings": stream}],
        }
        case = {"format": import_format, "text": text, "serverAddress": bind, "configJSON": json.dumps(config)}
        if label:
            case.update(label=label, udp=udp_expected)
        cases.append(case)
    server = {"log": {"loglevel": "warning"}, "inbounds": inbounds,
              "outbounds": [{"tag": "blocked", "protocol": "blackhole"},
                            loopback_outbound()],
              "routing": {"rules": [*server_rules, {"type": "field", "ip": ["198.51.100.0/24", "2001:db8::/32"], "outboundTag": "echo"}]}}
    envelope = {"cases": cases, "tcpPort": tcp_port, "udpPort": udp_port, "mode": mode, "probeHost": probe_host}
    invalid = invalid_imports(selected)
    if protocol == "import-v010":
        envelope["cases"] = [remnawave_profile(cases[0])]
        envelope["imports"] = link_imports(bind, pin)
        invalid = invalid_link_imports()
    if protocol == V011_IMPORT:
        envelope["cases"] = [subscription_profile(cases[0])]
        envelope["imports"] = vmess_plain_imports(bind)
        invalid = invalid_v011_imports()
    if invalid:
        envelope.update(redactionMarker=REDACTION_MARKER, invalidImports=invalid)
    (root / "server.json").write_text(json.dumps(server, indent=2) + "\n")
    (root / "v07-probe.json").write_text(json.dumps(envelope, indent=2) + "\n")


def sip002(method, password, host, port):
    """SIP002 requires Base64URL userinfo for AEAD-2017 methods."""
    userinfo = base64.urlsafe_b64encode(f"{method}:{password}".encode()).decode().rstrip("=")
    return f"ss://{userinfo}@{host}:{port}"


async def dns_listeners(loop, address, probe_host):
    """UDP and TCP DNS on one port number, so plain and tcp:// servers agree."""
    for _ in range(16):
        transport, _ = await loop.create_datagram_endpoint(lambda: DNS(probe_host), local_addr=(address, 0))
        try:
            server = await asyncio.start_server(lambda r, w: tcp_dns(r, w, probe_host), address,
                                                transport.get_extra_info("sockname")[1], limit=8192)
        except OSError:
            transport.close()
            continue
        return transport, server
    raise RuntimeError("no DNS port is free for both UDP and TCP")


class WireguardWatch(asyncio.DatagramProtocol):
    """Relays the WireGuard idle case's datagrams to the reference server on
    loopback, and logs each client source address and handshake initiation,
    never a payload. A device closed and started again sends from a new
    socket, so a handshake from a source not seen before shows a fresh device.
    """

    def __init__(self, upstream, log):
        self.upstream, self.log, self.relays = upstream, log, {}

    def connection_made(self, transport):
        self.transport = transport

    def record(self, event, source):
        self.log.write(json.dumps({"time": time.time(), "event": event, "source": f"{source[0]}:{source[1]}"}) + "\n")
        self.log.flush()

    def datagram_received(self, data, source):
        relay = self.relays.get(source)
        if relay is None:
            if len(self.relays) >= 64:
                return
            relay = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            relay.setblocking(False)
            relay.connect(self.upstream)
            self.relays[source] = relay
            asyncio.get_running_loop().add_reader(relay, self.reply, relay, source)
            self.record("new-source", source)
        # A WireGuard message starts with its type; 1 is a handshake initiation.
        if data[:1] == b"\x01":
            self.record("handshake-initiation", source)
        try:
            relay.send(data)
        except OSError:
            pass

    def reply(self, relay, source):
        try:
            data = relay.recv(65535)
        except OSError:
            return
        self.transport.sendto(data, source)

    def close(self):
        loop = asyncio.get_running_loop()
        for relay in self.relays.values():
            loop.remove_reader(relay)
            relay.close()
        self.relays.clear()


STUN_MAGIC = bytes.fromhex("2112a442")


class Stun(asyncio.DatagramProtocol):
    """Answers every Binding request with the XOR-MAPPED-ADDRESS of its source."""

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, address):
        if len(data) < 20 or data[:2] != b"\x00\x01" or data[4:8] != STUN_MAGIC:
            return
        ip = ipaddress.ip_address(address[0])
        ip = getattr(ip, "ipv4_mapped", None) or ip
        mask = STUN_MAGIC + data[8:20]
        value = (bytes([0, 1 if ip.version == 4 else 2]) + struct.pack("!H", address[1] ^ 0x2112)
                 + bytes(a ^ b for a, b in zip(ip.packed, mask)))
        attribute = struct.pack("!HH", 0x0020, len(value)) + value
        self.transport.sendto(struct.pack("!HH", 0x0101, len(attribute)) + mask + attribute, address)


class Rendezvous:
    """Hysteria's realm HTTP API, as far as Xray-core's realm server and a
    realm client use it: the server registers its addresses and listens on an
    event stream; a client's connect pushes a punch event to it, waits for the
    server's fresh addresses and answers with them. It carries no traffic.
    Ported from tests/support/realm_rendezvous.rs.
    """

    def __init__(self, token):
        self.token, self.realms, self.sessions, self.pending, self.registrations = token, {}, {}, {}, 0

    @staticmethod
    async def request(reader):
        line = (await reader.readline()).decode("latin-1").split()
        if len(line) < 2:
            return None
        length, bearer = 0, ""
        while True:
            name, _, value = (await reader.readline()).decode("latin-1").rstrip("\r\n").partition(":")
            if not name:
                break
            if name.lower() == "content-length":
                length = int(value)
            elif name.lower() == "authorization":
                bearer = value.strip().removeprefix("Bearer ")
        if not 0 <= length <= 65536:
            return None
        return line[0], line[1].lstrip("/").split("/"), bearer, await reader.readexactly(length)

    @staticmethod
    def respond(writer, status, body=None):
        payload = (json.dumps(body, separators=(",", ":")) + "\n").encode() if body is not None else b""
        head = f"HTTP/1.1 {status}\r\n"
        if payload:
            head += f"Content-Type: application/json\r\nContent-Length: {len(payload)}\r\n"
        writer.write(head.encode() + b"\r\n" + payload)

    async def handle(self, reader, writer):
        try:
            while True:
                request = await asyncio.wait_for(self.request(reader), 120)
                if request is None:
                    break
                method, parts, bearer, body = request
                document = json.loads(body) if body else {}
                listed = document.get("addresses") if isinstance(document, dict) else None
                addresses = [a for a in listed if isinstance(a, str)] if isinstance(listed, list) else None
                if (method, len(parts)) == ("POST", 2) and parts[0] == "v1":
                    if bearer != self.token:
                        self.respond(writer, "401 Unauthorized",
                                     {"error": "invalid_token", "message": "invalid realm token"})
                    else:
                        session = f"session-{self.registrations}"
                        self.registrations += 1
                        self.sessions[session] = {"addresses": addresses or [], "events": asyncio.Queue()}
                        self.realms[parts[1]] = session
                        self.respond(writer, "200 OK", {"session_id": session, "ttl": 60})
                elif (method, len(parts)) == ("DELETE", 2):
                    self.realms.pop(parts[1], None)
                    self.sessions.pop(bearer, None)
                    self.respond(writer, "204 No Content")
                elif (method, len(parts)) == ("POST", 3) and parts[2] == "heartbeat":
                    if bearer in self.sessions and addresses is not None:
                        self.sessions[bearer]["addresses"] = addresses
                    self.respond(writer, "200 OK", {"ttl": 60})
                elif (method, len(parts)) == ("GET", 3) and parts[2] == "events":
                    session = self.sessions.get(bearer)
                    if session is None:
                        self.respond(writer, "401 Unauthorized",
                                     {"error": "invalid_token", "message": "invalid session token"})
                    else:
                        writer.write(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n"
                                     b"Cache-Control: no-cache\r\nConnection: close\r\n\r\n")
                        while True:
                            await writer.drain()
                            writer.write(await session["events"].get())
                elif (method, len(parts)) == ("POST", 3) and parts[2] == "connect":
                    session = self.sessions.get(self.realms.get(parts[1]))
                    if session is None or bearer != self.token:
                        self.respond(writer, "404 Not Found",
                                     {"error": "realm_not_found", "message": "realm not registered"})
                    else:
                        nonce = document.get("nonce") if isinstance(document.get("nonce"), str) else ""
                        answer = self.pending[nonce] = asyncio.get_running_loop().create_future()
                        event = {"addresses": document.get("addresses"), "nonce": nonce, "obfs": document.get("obfs")}
                        session["events"].put_nowait(
                            f"event: punch\ndata: {json.dumps(event, separators=(',', ':'))}\n\n".encode())
                        try:
                            fresh = await asyncio.wait_for(answer, 10)
                        except TimeoutError:
                            fresh = []
                        self.pending.pop(nonce, None)
                        self.respond(writer, "200 OK", {"addresses": fresh or session["addresses"],
                                                        "nonce": nonce, "obfs": document.get("obfs")})
                elif (method, len(parts)) == ("POST", 4) and parts[2] == "connects":
                    answer = self.pending.pop(parts[3], None)
                    if answer is not None and not answer.done():
                        answer.set_result(addresses or [])
                        self.respond(writer, "204 No Content")
                    else:
                        self.respond(writer, "404 Not Found",
                                     {"error": "attempt_not_found", "message": "no pending attempt for nonce"})
                else:
                    self.respond(writer, "404 Not Found", {"error": "not_found", "message": "unknown path"})
                await writer.drain()
        except (TimeoutError, ConnectionError, asyncio.IncompleteReadError, ValueError):
            pass
        finally:
            writer.close()


def vlessenc(reference_binary):
    """A fresh ``xray vlessenc`` pair with X25519 authentication."""
    text = subprocess.check_output([str(reference_binary), "vlessenc"], text=True)
    section = next(part for part in text.split("Authentication: ") if part.startswith("X25519"))
    value = lambda key: next(line.removeprefix(f'"{key}": "').removesuffix('"')
                             for line in section.splitlines() if line.startswith(f'"{key}": "'))
    return value("decryption"), value("encryption")


def previous_inbound(inbound):
    """Whether the client reaches this inbound only on the previous release."""
    masks = inbound.get("streamSettings", {}).get("finalmask", {}).get("tcp", [])
    return any(mask["type"] == "xmc" for mask in masks)


def reference_servers(root):
    """The servers to start: [(config file name, whether it is the previous
    release's)]. server.json gives up the previous release's inbounds to
    server-previous.json, which has the same outbounds and routing."""
    server = json.loads((root / "server.json").read_text())
    previous = [inbound for inbound in server["inbounds"] if previous_inbound(inbound)]
    if not previous:
        return [("server.json", False)]
    (root / "server-previous.json").write_text(json.dumps({**server, "inbounds": previous}, indent=2) + "\n")
    current = [inbound for inbound in server["inbounds"] if not previous_inbound(inbound)]
    if not current:
        return [("server-previous.json", True)]
    (root / "server.json").write_text(json.dumps({**server, "inbounds": current}, indent=2) + "\n")
    return [("server.json", False), ("server-previous.json", True)]


def require_raw_icmp():
    try:
        socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP).close()
    except PermissionError:
        raise SystemExit("xicmp: Xray-core's server reads raw ICMP sockets; run this fixture as root, "
                         "or on Linux with CAP_NET_RAW") from None


async def start_storage(args, log):
    """The S3 stand-in of tools/xdrive-oracle on the bind address, with a fresh
    key pair, and the VLESS encryption pair XDRIVE requires.

    The stand-in checks every SigV4 signature. Its keys travel on its command
    line, visible to this host's other processes for the fixture's lifetime.
    """
    binary = getattr(args, "xdrive_standin", None)
    if binary is None:
        binary = args.output / "xdrive-standin"
        subprocess.run(["go", "-C", str(ROOT / "tools/xdrive-oracle/standin"), "build", "-mod=readonly",
                        "-o", str(binary), "."], check=True)
    access, secret = "V010" + secrets.token_hex(8).upper(), secrets.token_urlsafe(30)
    child = await asyncio.create_subprocess_exec(
        str(binary), "-mode", "s3", "-listen", f"{args.bind}:0", "-access", access, "-secret", secret,
        "-region", "eu-test-1", "-bucket", "xdrive-fixture",
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)

    async def refusals():
        # One "served" line per request would grow by megabytes a minute.
        async for line in child.stderr:
            if not line.startswith(b"served "):
                log.write(line)
                log.flush()

    reader = asyncio.create_task(refusals())
    try:
        endpoint = "http://" + json.loads(await asyncio.wait_for(child.stdout.readline(), 20))["http"]
    except (TimeoutError, ValueError, KeyError):
        child.kill()
        raise RuntimeError("the XDRIVE storage stand-in did not start") from None
    decryption, encryption = vlessenc(args.reference_binary)
    return child, reader, {"endpoint": endpoint, "access": access, "secret": secret, "region": "eu-test-1",
                           "bucket": "xdrive-fixture", "decryption": decryption, "encryption": encryption}


async def serve(args):
    loop = asyncio.get_running_loop()
    stop = asyncio.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, stop.set)
    direct_targets = getattr(args, "direct_targets", False)
    transports, children, tcp, tcp6, dns_tcp = [], [], None, None, None
    needed = set(GROUPS.get(args.protocol, (args.protocol,))) if SERVICES is None else set(SERVICES)
    services, listeners, storage, storage_log, rendezvous, realm = {}, [], None, None, None, None
    watch, sources_log = None, None
    try:
        if "xicmp" in needed:
            require_raw_icmp()
        echo_bind = "198.51.100.7" if direct_targets else "127.0.0.1"
        dns_bind = "198.51.100.53" if direct_targets else "127.0.0.1"
        handler = lambda r, w: tcp_echo(r, w, 1024 * 1024 * 1024 if args.mode == "resources" else 1024 * 1024)
        tcp = await asyncio.start_server(handler, echo_bind, 0, limit=8192)
        # Each fixture gets a fresh name so an OS-level negative answer from a
        # previous, stopped VPN does not poison the next baseline before DNS I/O.
        probe_host = f"v07-probe-{secrets.token_hex(6)}.test"
        transport, _ = await loop.create_datagram_endpoint(Echo, local_addr=(echo_bind, 0))
        transports.append(transport)
        transport, dns_tcp = await dns_listeners(loop, dns_bind, probe_host)
        transports.append(transport)
        tcp_port = tcp.sockets[0].getsockname()[1]
        udp_port, dns_port = (transport.get_extra_info("sockname")[1] for transport in transports)
        if direct_targets:
            tcp6 = await asyncio.start_server(handler, "2001:db8::7", tcp_port, limit=8192)
            transport, _ = await loop.create_datagram_endpoint(Echo, local_addr=("2001:db8::7", udp_port))
            transports.append(transport)
        if "vless-reverse" in needed and args.bind != echo_bind:
            # The bridge is the device: its freedom dials the echo and DNS
            # listeners itself, so they also listen on the LAN address.
            try:
                listeners.append(await asyncio.start_server(handler, args.bind, tcp_port, limit=8192))
                listeners.append(await asyncio.start_server(lambda r, w: tcp_dns(r, w, probe_host), args.bind,
                                                            dns_port, limit=8192))
                for protocol, target in ((Echo, udp_port), (lambda: DNS(probe_host), dns_port)):
                    transport, _ = await loop.create_datagram_endpoint(protocol, local_addr=(args.bind, target))
                    transports.append(transport)
            except OSError as error:
                raise RuntimeError(f"a target port is taken on {args.bind}; start the fixture again") from error
        if "realm" in needed:
            transport, _ = await loop.create_datagram_endpoint(Stun, local_addr=(args.bind, 0))
            transports.append(transport)
            rendezvous = Rendezvous(secrets.token_urlsafe(24))
            listeners.append(await asyncio.start_server(rendezvous.handle, args.bind, 0, limit=8192))
            realm = "v010-" + secrets.token_hex(8)
            meeting = listeners[-1].sockets[0].getsockname()[1]
            services["realm"] = {"url": f"realm+http://{rendezvous.token}@{args.bind}:{meeting}/{realm}",
                                 "stun": f"{args.bind}:{transport.get_extra_info('sockname')[1]}"}
        if "xdrive" in needed:
            storage_log = (args.output / "xdrive-standin.log").open("wb")
            storage, storage_reader, services["xdrive"] = await start_storage(args, storage_log)
        write_fixtures(args.output, args.bind, tcp_port, udp_port, dns_port,
                       protocol=args.protocol, port=args.port, mode=args.mode, probe_host=probe_host,
                       **({"direct_targets": True} if direct_targets else {}),
                       **({"services": services} if services else {}))
        if (args.output / WIREGUARD_WATCH).exists():
            relay = json.loads((args.output / WIREGUARD_WATCH).read_text())
            sources_log = (args.output / WIREGUARD_SOURCES).open("a")
            transport, watch = await loop.create_datagram_endpoint(
                lambda: WireguardWatch(("127.0.0.1", relay["upstream"]), sources_log),
                local_addr=(relay["listen"], relay["port"]))
            transports.append(transport)
        with (args.output / "server.log").open("wb") as log:
            for name, previous in reference_servers(args.output):
                children.append(await asyncio.create_subprocess_exec(
                    str(args.previous_reference_binary if previous else args.reference_binary),
                    "run", "-config", str(args.output / name), stdout=log, stderr=log))
            await asyncio.sleep(0.5)
            if any(child.returncode is not None for child in children):
                raise RuntimeError("reference exited; inspect private server.log")
            # A realm client is introduced only to a server that registered.
            for _ in range(200 if realm else 0):
                if realm in rendezvous.realms:
                    break
                await asyncio.sleep(0.1)
            else:
                if realm:
                    raise RuntimeError("the reference never registered its realm; inspect private server.log")
            print(f"Fixture ready: {args.output / 'v07-probe.json'}", flush=True)
            stopper = asyncio.create_task(stop.wait())
            exited = [asyncio.create_task(child.wait()) for child in children]
            try:
                done, _ = await asyncio.wait([stopper, *exited], timeout=args.seconds,
                                             return_when=asyncio.FIRST_COMPLETED)
                if done & set(exited):
                    raise RuntimeError("reference exited before fixture shutdown")
            finally:
                for task in (stopper, *exited):
                    task.cancel()
                await asyncio.gather(stopper, *exited, return_exceptions=True)
    finally:
        for child in children:
            if child.returncode is None:
                child.terminate()
        for child in children:
            try:
                await asyncio.wait_for(child.wait(), 5)
            except TimeoutError:
                child.kill()
                await child.wait()
        if storage:
            storage_reader.cancel()
            if storage.returncode is None:
                storage.kill()
            await storage.wait()
        if storage_log:
            storage_log.close()
        if watch:
            watch.close()
        if sources_log:
            sources_log.close()
        for server in (tcp, tcp6, dns_tcp):
            if server:
                server.close()
                await server.wait_closed()
        # The rendezvous holds its event streams open: close without waiting.
        for server in listeners:
            server.close()
        for transport in transports:
            transport.close()
        for name in ("server-wg.pem", "client-wg.pem", "tls.key", "tls.crt", "server.json",
                     "server-previous.json", "v07-probe.json", "xdrive-standin", WIREGUARD_WATCH):
            (args.output / name).unlink(missing_ok=True)
        # Combined suites generate each part's keys in its own directory.
        shutil.rmtree(args.output / "parts", ignore_errors=True)


def main():
    global VLESS_ENCRYPTION_BINARY
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bind", required=True, help="host IPv4 address reachable from the iPhone")
    parser.add_argument("--reference-binary", required=True, type=Path, help="Xray-core v26.12.22")
    parser.add_argument("--previous-reference-binary", type=Path,
                        help="Xray-core v26.11.9, which serves the xmc case and is required for it")
    parser.add_argument("--output", required=True, type=Path, help="new private directory")
    parser.add_argument("--seconds", type=int, default=600, help="maximum fixture lifetime (1..1800)")
    parser.add_argument("--protocol", choices=("both", "wireguard", "hysteria2", "v08", *V08_PROTOCOLS, "v09", *V09_PROTOCOLS,
                                               "v010", "smoke-v010", "import-v010", *V010_PROTOCOLS,
                                               *V011_PROTOCOLS), default="both")
    parser.add_argument("--port", type=int, help="explicit carrier port; requires a single protocol")
    parser.add_argument("--mode", choices=("smoke", "transitions", "lock-wake", "transitions-reset", "lifecycle", "resources", "udp-sweep"), default="smoke")
    parser.add_argument("--reference-sha256", help="expected binary SHA-256, instead of a clean Go VCS stamp check")
    parser.add_argument("--previous-reference-sha256", help="the same for --previous-reference-binary")
    parser.add_argument("--direct-targets", action="store_true",
                        help="bind pre-provisioned synthetic loopback targets without Freedom redirect")
    parser.add_argument("--xdrive-standin", type=Path,
                        help="built tools/xdrive-oracle/standin; without it XDRIVE cases build one with go")
    parser.add_argument("--vless-encryption", action="store_true",
                        help="give the v0.10 VLESS cases a fresh VLESS Encryption pair instead of \"none\", "
                             "which the core refuses toward a public --bind address")
    args = parser.parse_args()
    if args.direct_targets and args.protocol not in ("both", "wireguard", "hysteria2"):
        parser.error("--direct-targets requires WireGuard or Hysteria")
    if args.vless_encryption and args.protocol not in ("v010", "smoke-v010", *V010_PROTOCOLS):
        parser.error("--vless-encryption applies to the v0.10 cases")
    address = ipaddress.IPv4Address(args.bind)
    if address.is_unspecified or address.is_multicast or not 1 <= args.seconds <= 1800:
        parser.error("use a specific unicast IPv4 address and 1..1800 seconds")
    several = args.protocol in ("both", "import-v010", V011_SNIFF, V011_IMPORT, *GROUPS) and not SINGLE_CASE
    if args.port is not None and (several or not 1 <= args.port <= 65535):
        parser.error("an explicit port requires one protocol and a port in 1..65535")
    for digest in (args.reference_sha256, args.previous_reference_sha256):
        if digest and (len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest)):
            parser.error("reference SHA-256 must be 64 lowercase hex characters")
    if "xmc" in GROUPS.get(args.protocol, (args.protocol,)) and not args.previous_reference_binary:
        parser.error("the xmc case needs --previous-reference-binary, Xray-core v26.11.9")
    args.output = args.output.absolute()
    args.reference_binary = args.reference_binary.resolve(strict=True)
    verify_reference(args.reference_binary, args.reference_sha256)
    if args.previous_reference_binary:
        args.previous_reference_binary = args.previous_reference_binary.resolve(strict=True)
        verify_reference(args.previous_reference_binary, args.previous_reference_sha256, PREVIOUS_REFERENCE)
    if args.vless_encryption:
        VLESS_ENCRYPTION_BINARY = args.reference_binary
    os.umask(0o077)
    args.output.mkdir(mode=0o700, parents=True, exist_ok=False)
    asyncio.run(serve(args))


if __name__ == "__main__":
    main()
