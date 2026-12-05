"""The UDM's firewall log, sent as syslog: connections from the internet that were dropped at the
gateway, and connections let in through a port forward.

UniFi forwards its whole system log to a SIEM server; only the netfilter lines matter here:

  [WAN_LOCAL-D-2147483647] DESCR="[WAN_LOCAL]Block All Traffic" ... SRC=... PROTO=TCP ... DPT=8080
  [PREROUTING-DNAT-3] DESCR="PortForward DNAT [<forward name>]" ... SRC=... DPT=443

The tag is [<chain>-<action>-<rule id>]. Everything else (system messages, UniFi's CEF activity
events, the APs' and switches' logs) is ignored.
"""

from __future__ import annotations

import ipaddress
import logging
import re
import socket
import threading
import time
from dataclasses import dataclass
from typing import Callable

log = logging.getLogger(__name__)

# Not the internet: private, shared (CGNAT), loopback, link-local, multicast and unspecified ranges.
# Python's is_private/is_global also exclude the documentation ranges, which the tests use.
INTERNAL_NETS = tuple(ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "224.0.0.0/4", "0.0.0.0/8", "255.255.255.255/32",
    "::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8"))

TAG = re.compile(r"\[([A-Z0-9_]+)-([A-Z]+)-\d+\]")
DESCR = re.compile(r'DESCR="([^"]*)"')
CHAIN_PREFIX = re.compile(r"^\[[^\]]*\]\s*")  # "[WAN_LOCAL]Block All Traffic" -> "Block All Traffic"
FORWARD = re.compile(r"^PortForward DNAT \[(.+)\]$")
FIELD = {k: re.compile(rf"\b{k}=(\S+)") for k in ("SRC", "DST", "DPT", "PROTO")}


@dataclass(frozen=True)
class Hit:
    category: str  # fw (dropped at the gateway) or ok (let in by a port forward)
    src: str
    proto: str  # tcp, udp, ...
    port: int
    rule: str  # the firewall rule's name, or the port forward's; "" when the line has none
    chain: str = ""  # WAN_LOCAL (to the gateway itself), WAN_IN (to the LAN), PREROUTING (a port forward)
    dst: str = ""  # the address it was sent to, before any port forward

    @property
    def why(self) -> str:
        """`rule: Block All Traffic` or `forward: NPM 443 NAT`, for the wall."""
        if not self.rule:
            return ""
        return f"rule: {self.rule}" if self.category == "fw" else f"forward: {self.rule}"


def is_internet(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not any(addr.version == net.version and addr in net for net in INTERNAL_NETS)


def parse_line(line: str) -> Hit | None:
    tag = TAG.search(line)
    if not tag:
        return None
    fields = {k: (m.group(1) if (m := rx.search(line)) else None) for k, rx in FIELD.items()}
    if not fields["SRC"] or not fields["DPT"] or not fields["PROTO"] or not is_internet(fields["SRC"]):
        return None
    try:
        port = int(fields["DPT"])
    except ValueError:
        return None
    chain, action = tag.groups()
    proto, descr = fields["PROTO"].lower(), DESCR.search(line)
    if chain.startswith("WAN") and action in ("D", "R"):
        return Hit("fw", fields["SRC"], proto, port, CHAIN_PREFIX.sub("", descr.group(1)) if descr else "", chain,
                   fields["DST"] or "")
    if chain == "PREROUTING" and action == "DNAT":
        forward = FORWARD.match(descr.group(1)) if descr else None
        if forward:
            return Hit("ok", fields["SRC"], proto, port, forward.group(1), chain, fields["DST"] or "")
    return None


class SyslogListener(threading.Thread):
    """Reads syslog datagrams on a UDP port and hands each firewall hit to `sink(hit, received_at)`.
    Datagrams from addresses not in `allow` are dropped; a failing sink is logged, never fatal."""

    def __init__(self, port: int, allow: list[str], sink: Callable[[Hit, float], None], host: str = "0.0.0.0",
                 clock: Callable[[], float] = time.time):
        super().__init__(name="syslog", daemon=True)
        self.allow, self.sink, self.clock = set(allow), sink, clock
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((host, port))
        self.sock.settimeout(1.0)  # so stop() is noticed
        self._stop_event = threading.Event()

    @property
    def bound_port(self) -> int:
        return self.sock.getsockname()[1]

    def stop(self) -> None:
        self._stop_event.set()
        self.join(timeout=3)
        self.sock.close()

    def run(self) -> None:
        while not self._stop_event.is_set():
            try:
                data, addr = self.sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                if self._stop_event.is_set():
                    return
                log.exception("syslog receive failed")
                continue
            if addr[0] not in self.allow:
                continue
            at = self.clock()
            for line in data.decode("utf-8", errors="replace").splitlines():
                hit = parse_line(line)
                if hit is None:
                    continue
                try:
                    self.sink(hit, at)
                except Exception:
                    log.exception("handling a syslog hit failed")
