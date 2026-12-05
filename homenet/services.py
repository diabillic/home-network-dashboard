"""Names for the ports scanners knock on, so a row says `tcp/23 telnet` rather than `tcp/23`."""

from __future__ import annotations

NAMES = {
    20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 69: "tftp", 80: "http",
    81: "http-alt", 110: "pop3", 111: "rpcbind", 123: "ntp", 135: "msrpc", 137: "netbios", 138: "netbios",
    139: "netbios", 143: "imap", 161: "snmp", 179: "bgp", 389: "ldap", 443: "https", 445: "smb", 465: "smtps",
    500: "ike", 502: "modbus", 515: "printer", 554: "rtsp", 587: "submission", 623: "ipmi", 631: "ipp",
    636: "ldaps", 853: "dns-tls", 873: "rsync", 993: "imaps", 995: "pop3s", 1080: "socks", 1194: "openvpn",
    1433: "mssql", 1521: "oracle", 1701: "l2tp", 1723: "pptp", 1883: "mqtt", 1900: "ssdp", 2049: "nfs",
    2222: "ssh-alt", 2323: "telnet-alt", 2375: "docker", 2376: "docker-tls", 3000: "http-dev", 3128: "proxy",
    3306: "mysql", 3389: "rdp", 3478: "stun", 4443: "https-alt", 4500: "ipsec-nat", 5000: "upnp",
    5060: "sip", 5061: "sips", 5432: "postgres", 5555: "adb", 5900: "vnc", 5901: "vnc", 5985: "winrm",
    5986: "winrm-tls", 6379: "redis", 6443: "kubernetes", 6667: "irc", 7547: "tr-069", 8000: "http-alt",
    8008: "http-alt", 8080: "http-alt", 8081: "http-alt", 8088: "http-alt", 8443: "https-alt", 8888: "http-alt",
    9000: "http-alt", 9090: "http-alt", 9100: "jetdirect", 9200: "elasticsearch", 10000: "webmin",
    11211: "memcached", 27017: "mongodb", 32400: "plex", 51820: "wireguard",
}


def what(proto: str, port: int | None) -> str:
    """`tcp/23 telnet`, `tcp/49152` for a port without a name, or just the protocol without a port."""
    if port is None:
        return proto
    name = NAMES.get(port)
    return f"{proto}/{port} {name}" if name else f"{proto}/{port}"
