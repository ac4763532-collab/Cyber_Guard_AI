"""
CyberGuard AI — Network Deep Packet Inspection & GeoIP Forensics
============================================================================
Pure-Python PCAP/PCAPNG L2-L7 packet inspector and cached GeoIP enrichment
for the Analyst Network Telemetry Investigation Workbench.
"""

from __future__ import annotations

import re
import socket
import struct
from typing import Any, Optional
from urllib.request import Request, urlopen
import json

_GEO_CACHE: dict[str, dict[str, Any]] = {}

_SERVICE_PORT_NAMES: dict[int, str] = {
    20: "FTP-DATA",
    21: "FTP",
    22: "SSH",
    23: "TELNET",
    25: "SMTP",
    53: "DNS",
    67: "DHCP",
    68: "DHCP",
    80: "HTTP",
    110: "POP3",
    123: "NTP",
    135: "RPC",
    139: "NetBIOS",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    587: "SMTP-TLS",
    993: "IMAPS",
    995: "POP3S",
    1080: "SOCKS",
    1433: "MSSQL",
    3306: "MySQL",
    3389: "RDP",
    4444: "C2-Metasploit",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
}

_ABUSED_TLDS = (".tk", ".ml", ".ga", ".cf", ".gq", ".top", ".click", ".work", ".date", ".loan", ".win", ".bid")


def is_private_ip(ip: Optional[str]) -> bool:
    if not ip:
        return True
    if ip.startswith(("10.", "192.168.", "127.", "169.254.", "0.")):
        return True
    if ip.startswith("172."):
        parts = ip.split(".")
        if len(parts) == 4 and parts[1].isdigit() and 16 <= int(parts[1]) <= 31:
            return True
    return False


def lookup_ip_geo(ip: Optional[str]) -> dict[str, Any]:
    """Return cached GeoIP intelligence (country, city, ISP, lat/lon) for a public IP."""
    clean_ip = (ip or "").strip()
    if not clean_ip or clean_ip == "0.0.0.0":
        return {"ip": clean_ip or "0.0.0.0", "is_private": True, "label": "Unknown"}

    if is_private_ip(clean_ip):
        return {
            "ip": clean_ip,
            "is_private": True,
            "country": "Local Network",
            "city": "Private Subnet",
            "region": "LAN",
            "isp": "Internal / RFC1918",
            "asn": "Private",
            "latitude": None,
            "longitude": None,
            "map_url": None,
        }

    if clean_ip in _GEO_CACHE:
        return _GEO_CACHE[clean_ip]

    result: dict[str, Any] = {
        "ip": clean_ip,
        "is_private": False,
        "country": "Unknown",
        "city": "Unknown",
        "region": "",
        "isp": "Unknown",
        "asn": "",
        "latitude": None,
        "longitude": None,
        "map_url": None,
    }

    providers = [
        ("ipapi", f"https://ipapi.co/{clean_ip}/json/"),
        ("ipwho", f"https://ipwho.is/{clean_ip}"),
        ("ip-api", f"http://ip-api.com/json/{clean_ip}"),
    ]
    for kind, url in providers:
        try:
            req = Request(url, headers={"User-Agent": "CyberGuardAI/1.0"})
            with urlopen(req, timeout=3.0) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="replace"))
            if kind == "ipapi" and data.get("latitude") is not None:
                lat, lon = float(data["latitude"]), float(data["longitude"])
                result.update({
                    "country": data.get("country_name") or data.get("country") or "Unknown",
                    "country_code": data.get("country_code") or "",
                    "city": data.get("city") or "Unknown",
                    "region": data.get("region") or "",
                    "isp": data.get("org") or "Unknown",
                    "asn": str(data.get("asn") or ""),
                    "latitude": lat,
                    "longitude": lon,
                    "map_url": f"https://www.google.com/maps?q={lat},{lon}",
                })
                break
            elif kind == "ipwho" and data.get("success", True) is not False and data.get("latitude") is not None:
                lat, lon = float(data["latitude"]), float(data["longitude"])
                conn = data.get("connection") or {}
                result.update({
                    "country": data.get("country") or "Unknown",
                    "country_code": data.get("country_code") or "",
                    "city": data.get("city") or "Unknown",
                    "region": data.get("region") or "",
                    "isp": conn.get("isp") or conn.get("org") or "Unknown",
                    "asn": str(conn.get("asn") or ""),
                    "latitude": lat,
                    "longitude": lon,
                    "map_url": f"https://www.google.com/maps?q={lat},{lon}",
                })
                break
            elif kind == "ip-api" and data.get("status") == "success" and data.get("lat") is not None:
                lat, lon = float(data["lat"]), float(data["lon"])
                result.update({
                    "country": data.get("country") or "Unknown",
                    "country_code": data.get("countryCode") or "",
                    "city": data.get("city") or "Unknown",
                    "region": data.get("regionName") or "",
                    "isp": data.get("isp") or data.get("org") or "Unknown",
                    "asn": str(data.get("as") or ""),
                    "latitude": lat,
                    "longitude": lon,
                    "map_url": f"https://www.google.com/maps?q={lat},{lon}",
                })
                break
        except Exception:
            continue

    if result["latitude"] is not None:
        _GEO_CACHE[clean_ip] = result
    return result


def _format_mac(raw: bytes) -> str:
    return ":".join(f"{b:02x}" for b in raw)


def _extract_dns_domain(payload: bytes) -> Optional[str]:
    if len(payload) < 13:
        return None
    idx = 12
    labels: list[str] = []
    while idx < len(payload):
        length = payload[idx]
        if length == 0:
            break
        if length > 63 or idx + 1 + length > len(payload):
            return None
        label = payload[idx + 1 : idx + 1 + length].decode("ascii", errors="ignore")
        if label:
            labels.append(label)
        idx += 1 + length
    domain = ".".join(labels)
    return domain if "." in domain and len(domain) <= 253 else None


def _extract_tls_client_hello(payload: bytes) -> tuple[Optional[str], Optional[str]]:
    """Extract (tls_version, sni_hostname) from a TLS ClientHello payload."""
    if len(payload) < 43 or payload[0] != 0x16 or payload[5] != 0x01:
        return None, None
    rec_ver = struct.unpack("!H", payload[1:3])[0]
    ver_map = {0x0301: "TLS 1.0", 0x0302: "TLS 1.1", 0x0303: "TLS 1.2", 0x0304: "TLS 1.3"}
    tls_ver = ver_map.get(rec_ver, f"TLS 0x{rec_ver:04x}")

    try:
        pos = 43
        if pos >= len(payload):
            return tls_ver, None
        sid_len = payload[pos]
        pos += 1 + sid_len
        if pos + 2 > len(payload):
            return tls_ver, None
        cs_len = struct.unpack("!H", payload[pos : pos + 2])[0]
        pos += 2 + cs_len
        if pos >= len(payload):
            return tls_ver, None
        comp_len = payload[pos]
        pos += 1 + comp_len
        if pos + 2 > len(payload):
            return tls_ver, None
        ext_end = pos + 2 + struct.unpack("!H", payload[pos : pos + 2])[0]
        pos += 2
        while pos + 4 <= min(ext_end, len(payload)):
            ext_type, ext_len = struct.unpack("!HH", payload[pos : pos + 4])
            pos += 4
            if ext_type == 0x0000 and pos + 5 <= len(payload):  # SNI
                name_len = struct.unpack("!H", payload[pos + 3 : pos + 5])[0]
                sni = payload[pos + 5 : pos + 5 + name_len].decode("ascii", errors="ignore")
                if sni:
                    return tls_ver, sni
            pos += ext_len
    except Exception:
        pass
    return tls_ver, None


def _extract_http_info(payload: bytes) -> dict[str, Any]:
    if not payload or not any(payload.startswith(p) for p in (b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ", b"OPTIONS ", b"HTTP/1.")):
        return {}
    text = payload[:2048].decode("latin-1", errors="ignore")
    lines = text.split("\r\n")
    if not lines:
        return {}
    first = lines[0].strip()
    info: dict[str, Any] = {}
    if first.startswith("HTTP/1."):
        parts = first.split(" ", 2)
        if len(parts) >= 2 and parts[1].isdigit():
            info["status_code"] = int(parts[1])
    else:
        parts = first.split(" ")
        if len(parts) >= 2:
            info["method"] = parts[0]
            info["path"] = parts[1]
    for line in lines[1:]:
        low = line.lower()
        if low.startswith("host:"):
            info["host"] = line.split(":", 1)[1].strip()
        elif low.startswith("user-agent:"):
            info["user_agent"] = line.split(":", 1)[1].strip()[:180]
    if info.get("host") and info.get("path"):
        info["url"] = f"http://{info['host']}{info['path']}"
    return info


def decode_packet_with_forensics(pkt: bytes, linktype: int, ts: Optional[float] = None) -> Optional[dict[str, Any]]:
    """Decode L2-L7 fields from a single packet."""
    offset = 0
    src_mac: Optional[str] = None
    dst_mac: Optional[str] = None

    if linktype == 1:
        if len(pkt) < 14:
            return None
        dst_mac = _format_mac(pkt[0:6])
        src_mac = _format_mac(pkt[6:12])
        eth_type = struct.unpack("!H", pkt[12:14])[0]
        offset = 14
        if eth_type == 0x8100 and len(pkt) >= 18:
            eth_type = struct.unpack("!H", pkt[16:18])[0]
            offset = 18
        if eth_type != 0x0800:
            return None
    elif linktype == 113:
        if len(pkt) < 16:
            return None
        eth_type = struct.unpack("!H", pkt[14:16])[0]
        offset = 16
        if eth_type != 0x0800:
            return None
    elif linktype != 101:
        if len(pkt) >= 20 and (pkt[0] >> 4) == 4:
            offset = 0
        else:
            return None

    if len(pkt) < offset + 20 or (pkt[offset] >> 4) != 4:
        return None
    ihl = (pkt[offset] & 0x0F) * 4
    if ihl < 20 or len(pkt) < offset + ihl:
        return None

    total_len = struct.unpack("!H", pkt[offset + 2 : offset + 4])[0] or len(pkt)
    proto_num = pkt[offset + 9]
    src_ip = socket.inet_ntoa(pkt[offset + 12 : offset + 16])
    dst_ip = socket.inet_ntoa(pkt[offset + 16 : offset + 20])

    l4_offset = offset + ihl
    src_port = 0
    dst_port = 0
    proto_name = "OTHER"
    app_proto = None
    is_failed_conn = False
    l7_payload = b""

    if proto_num == 6 and len(pkt) >= l4_offset + 20:
        proto_name = "TCP"
        src_port, dst_port = struct.unpack("!HH", pkt[l4_offset : l4_offset + 4])
        tcp_hdr_len = ((pkt[l4_offset + 12] >> 4) & 0x0F) * 4
        flags = pkt[l4_offset + 13]
        if flags & 0x04:  # RST
            is_failed_conn = True
        l7_payload = pkt[l4_offset + max(20, tcp_hdr_len) :]
    elif proto_num == 17 and len(pkt) >= l4_offset + 8:
        proto_name = "UDP"
        src_port, dst_port = struct.unpack("!HH", pkt[l4_offset : l4_offset + 4])
        l7_payload = pkt[l4_offset + 8 :]
    elif proto_num == 1:
        proto_name = "ICMP"
        app_proto = "ICMP"
    else:
        proto_name = f"IP/{proto_num}"

    dns_domain = None
    tls_ver = None
    tls_sni = None
    http_info: dict[str, Any] = {}

    if dst_port == 53 or src_port == 53:
        app_proto = "DNS"
        dns_domain = _extract_dns_domain(l7_payload if proto_name == "UDP" else l7_payload[2:])
    elif l7_payload:
        http_info = _extract_http_info(l7_payload)
        if http_info:
            app_proto = "HTTP"
        else:
            tls_ver, tls_sni = _extract_tls_client_hello(l7_payload)
            if tls_ver:
                app_proto = "HTTPS/TLS"

    if not app_proto:
        app_proto = _SERVICE_PORT_NAMES.get(dst_port) or _SERVICE_PORT_NAMES.get(src_port) or proto_name

    return {
        "source_ip": src_ip,
        "destination_ip": dst_ip,
        "source_port": src_port,
        "destination_port": dst_port,
        "protocol": proto_name,
        "app_protocol": app_proto,
        "bytes": total_len,
        "ts": ts,
        "src_mac": src_mac,
        "dst_mac": dst_mac,
        "failed": is_failed_conn,
        "dns_domain": dns_domain,
        "tls_version": tls_ver,
        "tls_sni": tls_sni,
        "http_info": http_info,
    }
