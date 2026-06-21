#!/usr/bin/env python3
"""
Network Reconnaissance & Vulnerability Assessment Tool
======================================================
PASSIVE / READ-ONLY — FOR AUTHORIZED AUDITS ONLY

DISCLAIMER
----------
This script performs network discovery and security posture assessment.
Use ONLY on networks you own or have explicit written authorization to audit.
Unauthorized scanning may violate local laws and organizational policy.

The tool does NOT:
  - Brute-force credentials
  - Exploit vulnerabilities
  - Inject payloads or modify target systems

It MAY perform minimally intrusive actions (ICMP ping, TCP connect scans,
banner reads, optional SNMP sysDescr queries) that are standard in
authorized vulnerability assessments.

Dependencies (see requirements-network-recon.txt):
  pip install python-nmap requests paramiko

Optional:
  pip install scapy   # alternative discovery (often requires root)

Usage:
  python3 network_recon_audit.py 192.168.1.0/24
  python3 network_recon_audit.py 10.0.0.1 -o report.json --format json -v
  python3 network_recon_audit.py 172.16.0.0/24 --no-snmp --timeout 3

Creator: falconfox
"""

from __future__ import annotations

import argparse
import csv
import ipaddress
import json
import re
import socket
import ssl
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
try:
    import nmap
except ImportError:
    print("ERROR: python-nmap is required.  pip install python-nmap", file=sys.stderr)
    sys.exit(1)

try:
    import requests
except ImportError:
    print("ERROR: requests is required.  pip install requests", file=sys.stderr)
    sys.exit(1)

try:
    import paramiko
except ImportError:
    paramiko = None  # SSH banner fallback uses raw sockets


# ---------------------------------------------------------------------------
# Constants — ports, timeouts, reference data
# ---------------------------------------------------------------------------

# Ports commonly associated with network infrastructure management.
SCAN_PORTS = (
    "21,22,23,80,443,161,162,830,4433,8080,8443,"
    "179,636,989,990,10443"
)

# Services that warrant security concern when exposed.
INSECURE_MGMT_PORTS: dict[int, str] = {
    23: "Telnet (cleartext management)",
    80: "HTTP (unencrypted web management)",
    8080: "HTTP alternate (often unencrypted management)",
}

# Ports where default credentials are historically common (flag only — never login).
DEFAULT_CRED_PORT_FLAGS: dict[int, str] = {
    23: "Telnet — historically targeted for default credentials",
    80: "HTTP management — commonly ships with vendor default credentials",
    8080: "HTTP alternate — commonly ships with vendor default credentials",
    443: "HTTPS management — verify default credentials have been changed",
}

# Embedded EOL/EOS reference data (extend as needed).
# Dates are approximate vendor-published milestones for common platforms.
EOL_DATABASE: list[dict[str, Any]] = [
    {
        "vendor": "Cisco",
        "product": "IOS",
        "version_pattern": r"^12\.[0-4]",
        "status": "End-of-Sale / End-of-Support",
        "eol_date": "2016-09-30",
        "notes": "IOS 12.4 and earlier — migrate to supported release",
    },
    {
        "vendor": "Cisco",
        "product": "IOS",
        "version_pattern": r"^15\.0",
        "status": "End-of-Support",
        "eol_date": "2020-03-31",
        "notes": "IOS 15.0 — upgrade recommended",
    },
    {
        "vendor": "Cisco",
        "product": "IOS-XE",
        "version_pattern": r"^3\.[0-6]",
        "status": "End-of-Support",
        "eol_date": "2021-07-31",
        "notes": "IOS-XE 3.x — upgrade to 17.x train",
    },
    {
        "vendor": "Juniper",
        "product": "Junos",
        "version_pattern": r"^12\.",
        "status": "End-of-Support",
        "eol_date": "2019-12-31",
        "notes": "Junos 12.x — upgrade required",
    },
    {
        "vendor": "Juniper",
        "product": "Junos",
        "version_pattern": r"^15\.",
        "status": "End-of-Support",
        "eol_date": "2021-12-31",
        "notes": "Junos 15.x — upgrade required",
    },
    {
        "vendor": "Fortinet",
        "product": "FortiOS",
        "version_pattern": r"^5\.",
        "status": "End-of-Support",
        "eol_date": "2020-12-31",
        "notes": "FortiOS 5.x — upgrade to 7.x",
    },
    {
        "vendor": "Fortinet",
        "product": "FortiOS",
        "version_pattern": r"^6\.0",
        "status": "End-of-Support",
        "eol_date": "2022-09-30",
        "notes": "FortiOS 6.0 — upgrade recommended",
    },
    {
        "vendor": "Palo Alto",
        "product": "PAN-OS",
        "version_pattern": r"^8\.",
        "status": "End-of-Support",
        "eol_date": "2022-03-01",
        "notes": "PAN-OS 8.x — upgrade to 10.x/11.x",
    },
    {
        "vendor": "MikroTik",
        "product": "RouterOS",
        "version_pattern": r"^6\.4[0-9]",
        "status": "End-of-Support",
        "eol_date": "2023-03-01",
        "notes": "RouterOS 6.x legacy branch — verify current support status",
    },
]

# Banner / sysDescr regex patterns for vendor and version extraction.
VENDOR_PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    ("Cisco", "IOS-XE", re.compile(r"Cisco IOS Software.*Version\s+([\d\w\(\)\.]+)", re.I)),
    ("Cisco", "IOS-XE", re.compile(r"IOS-XE Software.*Version\s+([\d\w\(\)\.]+)", re.I)),
    ("Cisco", "IOS", re.compile(r"Cisco Internetwork Operating System.*Version\s+([\d\w\(\)\.]+)", re.I)),
    ("Cisco", "IOS", re.compile(r"Cisco IOS.*Version\s+([\d\w\(\)\.]+)", re.I)),
    ("Cisco", "NX-OS", re.compile(r"Cisco Nexus Operating System.*Version\s+([\d\w\(\)\.]+)", re.I)),
    ("Juniper", "Junos", re.compile(r"Juniper.*JUNOS\s+([\d\w\.\-]+)", re.I)),
    ("Juniper", "Junos", re.compile(r"Kernel JUNOS\s+([\d\w\.\-]+)", re.I)),
    ("Fortinet", "FortiOS", re.compile(r"FortiGate.*v([\d\.]+)", re.I)),
    ("Fortinet", "FortiOS", re.compile(r"FortiOS.*v?([\d\.]+)", re.I)),
    ("Palo Alto", "PAN-OS", re.compile(r"PAN-OS\s+([\d\.]+)", re.I)),
    ("HP", "ProCurve", re.compile(r"ProCurve.*Software.*Revision\s+([\w\.\-]+)", re.I)),
    ("Aruba", "AOS", re.compile(r"ArubaOS.*Version\s+([\d\.\w]+)", re.I)),
    ("MikroTik", "RouterOS", re.compile(r"RouterOS\s+([\d\.\w]+)", re.I)),
]

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_CACHE: dict[str, list[dict[str, str]]] = {}


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------

@dataclass
class DeviceFinding:
    """Aggregated reconnaissance results for a single host."""

    ip: str
    hostname: str = ""
    state: str = "unknown"
    vendor: str = ""
    product: str = ""
    version: str = ""
    open_ports: list[int] = field(default_factory=list)
    banners: dict[str, str] = field(default_factory=dict)
    eol_status: str = ""
    eol_date: str = ""
    eol_notes: str = ""
    cves: list[dict[str, str]] = field(default_factory=list)
    security_concerns: list[str] = field(default_factory=list)
    scan_errors: list[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Logging / verbosity
# ---------------------------------------------------------------------------

class Logger:
    """Simple leveled logger for terminal output."""

    def __init__(self, verbosity: int = 1) -> None:
        self.verbosity = verbosity

    def debug(self, msg: str) -> None:
        if self.verbosity >= 2:
            print(f"[DEBUG] {msg}")

    def info(self, msg: str) -> None:
        if self.verbosity >= 1:
            print(f"[INFO]  {msg}")

    def warn(self, msg: str) -> None:
        print(f"[WARN]  {msg}")

    def error(self, msg: str) -> None:
        print(f"[ERROR] {msg}", file=sys.stderr)


# ---------------------------------------------------------------------------
# Network discovery
# ---------------------------------------------------------------------------

def validate_target(target: str) -> str:
    """Accept a single IP or CIDR and return a normalized nmap target string."""
    try:
        if "/" in target:
            network = ipaddress.ip_network(target, strict=False)
            return str(network)
        ipaddress.ip_address(target)
        return target
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"Invalid target '{target}': {exc}") from exc


def discover_hosts(
    target: str,
    timeout: int,
    log: Logger,
) -> list[str]:
    """
    Ping-sweep the target range using nmap to find live hosts.
    Minimally intrusive: ICMP echo only, no port scan at this stage.
    """
    log.info(f"Discovering live hosts in {target} ...")
    scanner = nmap.PortScanner()
    try:
        scanner.scan(
            hosts=target,
            arguments=f"-sn -PE --host-timeout {timeout}s --max-retries 1",
        )
    except nmap.PortScannerError as exc:
        log.error(f"Host discovery failed: {exc}")
        return []

    live = [
        host
        for host in scanner.all_hosts()
        if scanner[host].state() == "up"
    ]
    log.info(f"Found {len(live)} live host(s)")
    return live


def scan_host_ports(
    ip: str,
    timeout: int,
    log: Logger,
) -> tuple[list[int], dict[str, str], str]:
    """
    TCP connect scan of common infrastructure ports with service detection.
    Returns (open_ports, service_banners, hostname).
    """
    scanner = nmap.PortScanner()
    port_str = SCAN_PORTS
    args = (
        f"-sT -sV --version-intensity 2 "
        f"--host-timeout {timeout * 3}s "
        f"--script=banner "
        f"-T3"
    )

    log.debug(f"Port scanning {ip} ...")
    try:
        scanner.scan(ip, ports=port_str, arguments=args)
    except nmap.PortScannerError as exc:
        log.warn(f"Port scan error on {ip}: {exc}")
        return [], {}, ""

    if ip not in scanner.all_hosts():
        return [], {}, ""

    host_data = scanner[ip]
    hostname = host_data.hostname() or ""

    open_ports: list[int] = []
    banners: dict[str, str] = {}

    for proto in host_data.all_protocols():
        for port in host_data[proto]:
            port_info = host_data[proto][port]
            if port_info.get("state") != "open":
                continue
            open_ports.append(int(port))
            name = port_info.get("name", "unknown")
            product = port_info.get("product", "")
            version = port_info.get("version", "")
            extrainfo = port_info.get("extrainfo", "")
            banner_parts = [p for p in (product, version, extrainfo) if p]
            banner = " ".join(banner_parts).strip()
            if banner:
                banners[f"{port}/{name}"] = banner

    return sorted(open_ports), banners, hostname


# ---------------------------------------------------------------------------
# Passive banner grabbing (no authentication)
# ---------------------------------------------------------------------------

def _recv_banner(sock: socket.socket, timeout: float) -> str:
    """Read whatever the service sends without sending credentials."""
    sock.settimeout(timeout)
    try:
        data = sock.recv(4096)
        return data.decode("utf-8", errors="replace").strip()
    except (socket.timeout, OSError):
        return ""


def grab_ssh_banner(ip: str, port: int, timeout: float) -> str:
    """Read SSH server identification string — no login attempted."""
    if paramiko:
        try:
            transport = paramiko.Transport((ip, port))
            transport.connect()
            banner = transport.remote_version or ""
            transport.close()
            return banner
        except Exception:
            pass

    # Raw socket fallback
    try:
        with socket.create_connection((ip, port), timeout=timeout) as sock:
            return _recv_banner(sock, timeout)
    except OSError:
        return ""


def grab_telnet_banner(ip: str, port: int, timeout: float) -> str:
    """Read Telnet banner — connection only, no credentials sent."""
    try:
        with socket.create_connection((ip, port), timeout=timeout) as sock:
            return _recv_banner(sock, timeout)
    except OSError:
        return ""


def grab_http_banner(ip: str, port: int, timeout: float, use_tls: bool) -> str:
    """Fetch Server header from HTTP/HTTPS — GET only, no auth."""
    scheme = "https" if use_tls else "http"
    url = f"{scheme}://{ip}:{port}/"
    try:
        resp = requests.get(
            url,
            timeout=timeout,
            verify=False,  # We are fingerprinting, not validating certs
            allow_redirects=False,
            headers={"User-Agent": "NetworkReconAudit/1.0 (authorized audit)"},
        )
        server = resp.headers.get("Server", "")
        body_snip = resp.text[:300] if resp.text else ""
        return f"{server} {body_snip}".strip()
    except requests.RequestException:
        return ""


def grab_banners_for_host(
    ip: str,
    open_ports: list[int],
    timeout: float,
    log: Logger,
) -> dict[str, str]:
    """Supplement nmap banners with direct passive reads on key ports."""
    extra: dict[str, str] = {}

    for port in open_ports:
        if port == 22:
            banner = grab_ssh_banner(ip, port, timeout)
            if banner:
                extra["22/ssh"] = banner
        elif port == 23:
            banner = grab_telnet_banner(ip, port, timeout)
            if banner:
                extra["23/telnet"] = banner
        elif port == 80:
            banner = grab_http_banner(ip, port, timeout, use_tls=False)
            if banner:
                extra["80/http"] = banner
        elif port in (443, 8443, 4433, 10443):
            banner = grab_http_banner(ip, port, timeout, use_tls=True)
            if banner:
                extra[f"{port}/https"] = banner

    log.debug(f"Extra banners for {ip}: {list(extra.keys())}")
    return extra


# ---------------------------------------------------------------------------
# SNMP sysDescr (read-only, community string required — default 'public')
# ---------------------------------------------------------------------------

def snmp_sysdescr(ip: str, community: str, timeout: float, log: Logger) -> str:
    """
    Query SNMPv2c sysDescr OID 1.3.6.1.2.1.1.1.0.
    Read-only; requires SNMP to be enabled on the target.
    """
    # Lightweight BER encoder for a basic SNMP GET request.
    def _encode_length(length: int) -> bytes:
        if length < 0x80:
            return bytes([length])
        encoded = length.to_bytes((length.bit_length() + 7) // 8, "big")
        return bytes([0x80 | len(encoded)]) + encoded

    def _encode_tlv(tag: int, value: bytes) -> bytes:
        return bytes([tag]) + _encode_length(len(value)) + value

    community_b = community.encode()
    oid_parts = [1, 3, 6, 1, 2, 1, 1, 1, 0]
    oid_bytes = bytes([0x06, len(oid_parts) + 1, 0x2B])  # 1.3 = 0x2B
    for part in oid_parts[2:]:
        oid_bytes += bytes([part])

    varbind = _encode_tlv(0x30, _encode_tlv(0x06, oid_bytes[2:]) + _encode_tlv(0x05, b""))
    pdu = _encode_tlv(
        0xA0,
        _encode_tlv(0x02, (1).to_bytes(1, "big"))
        + _encode_tlv(0x02, (0).to_bytes(1, "big"))
        + _encode_tlv(0x02, (0).to_bytes(1, "big"))
        + _encode_tlv(0x30, varbind),
    )
    message = _encode_tlv(
        0x30,
        _encode_tlv(0x02, (1).to_bytes(1, "big"))
        + _encode_tlv(0x04, community_b)
        + pdu,
    )

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.sendto(message, (ip, 161))
            data, _ = sock.recvfrom(4096)
            # Extract printable payload — crude but sufficient for sysDescr.
            text = data.decode("utf-8", errors="replace")
            match = re.search(r"([\w\-\.\s,/():]+)", text)
            if match and len(match.group(1)) > 10:
                return text
    except OSError as exc:
        log.debug(f"SNMP query failed for {ip}: {exc}")
    return ""


# ---------------------------------------------------------------------------
# Vendor / version fingerprinting
# ---------------------------------------------------------------------------

def normalize_version(raw: str) -> str:
    """Strip build labels to a comparable version token."""
    cleaned = raw.strip().rstrip(",")
    cleaned = re.sub(r"[A-Za-z]+$", "", cleaned)  # trailing letter build tags
    return cleaned.strip()


def fingerprint_device(all_banners: dict[str, str]) -> tuple[str, str, str]:
    """
    Parse collected banners and return (vendor, product, version).
    Falls back to empty strings if no match.
    """
    combined = " | ".join(all_banners.values())

    for vendor, product, pattern in VENDOR_PATTERNS:
        match = pattern.search(combined)
        if match:
            return vendor, product, normalize_version(match.group(1))

    # Generic fallback heuristics
    lower = combined.lower()
    if "cisco" in lower:
        return "Cisco", "Unknown", ""
    if "juniper" in lower or "junos" in lower:
        return "Juniper", "Junos", ""
    if "fortinet" in lower or "fortigate" in lower:
        return "Fortinet", "FortiOS", ""
    if "palo alto" in lower or "pan-os" in lower:
        return "Palo Alto", "PAN-OS", ""
    if "mikrotik" in lower or "routeros" in lower:
        return "MikroTik", "RouterOS", ""
    if "aruba" in lower:
        return "Aruba", "AOS", ""
    if "procurve" in lower or "hp" in lower:
        return "HP", "ProCurve", ""

    return "", "", ""


# ---------------------------------------------------------------------------
# EOL / EOS checks
# ---------------------------------------------------------------------------

def check_eol(vendor: str, product: str, version: str) -> tuple[str, str, str]:
    """Cross-reference detected version against embedded EOL database."""
    if not version:
        return "", "", ""

    for entry in EOL_DATABASE:
        if entry["vendor"].lower() != vendor.lower():
            continue
        if entry["product"].lower() != product.lower():
            continue
        if re.search(entry["version_pattern"], version):
            return entry["status"], entry.get("eol_date", ""), entry.get("notes", "")

    return "No EOL match in local database", "", "Verify against vendor lifecycle portal"


# ---------------------------------------------------------------------------
# NVD CVE lookup
# ---------------------------------------------------------------------------

def query_nvd_cves(
    vendor: str,
    product: str,
    version: str,
    max_results: int,
    log: Logger,
) -> list[dict[str, str]]:
    """
    Query NIST NVD API 2.0 for CVEs related to the detected platform.
    Rate-limited; results are cached per keyword.
    """
    if not vendor and not product:
        return []

    keyword = " ".join(p for p in (vendor, product, version) if p).strip()
    if keyword in NVD_CACHE:
        return NVD_CACHE[keyword]

    params = {
        "keywordSearch": keyword,
        "resultsPerPage": max_results,
    }
    headers = {"User-Agent": "NetworkReconAudit/1.0 (authorized audit; falconfox)"}

    log.debug(f"NVD query: {keyword}")
    try:
        resp = requests.get(NVD_API_URL, params=params, headers=headers, timeout=15)
        resp.raise_for_status()
        data = resp.json()
    except requests.RequestException as exc:
        log.warn(f"NVD API request failed: {exc}")
        NVD_CACHE[keyword] = []
        return []

    cves: list[dict[str, str]] = []
    for item in data.get("vulnerabilities", [])[:max_results]:
        cve = item.get("cve", {})
        cve_id = cve.get("id", "")
        descriptions = cve.get("descriptions", [])
        summary = ""
        for desc in descriptions:
            if desc.get("lang") == "en":
                summary = desc.get("value", "")
                break
        metrics = cve.get("metrics", {})
        severity = ""
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if key in metrics and metrics[key]:
                severity = metrics[key][0].get("cvssData", {}).get("baseSeverity", "")
                break
        cves.append({
            "id": cve_id,
            "severity": severity,
            "summary": summary[:200],
        })

    # NVD requests without API key: respect 6-second public rate limit.
    time.sleep(6)
    NVD_CACHE[keyword] = cves
    return cves


# ---------------------------------------------------------------------------
# TLS / protocol checks (passive handshake probe — no exploitation)
# ---------------------------------------------------------------------------

def check_deprecated_tls(ip: str, port: int, timeout: float) -> list[str]:
    """
    Attempt TLS handshakes with deprecated protocol versions.
    Reports which legacy protocols the host still accepts.
    """
    concerns: list[str] = []
    deprecated = [
        (ssl.PROTOCOL_SSLv23, "SSLv3/TLS negotiation (legacy)"),
    ]

    # Python 3.14 may not expose SSLv2/SSLv3 directly; probe via context options.
    for proto, label in deprecated:
        try:
            ctx = ssl.SSLContext(proto)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ctx.options |= ssl.OP_NO_SSLv2
            # Deliberately allow SSLv3 probe by clearing OP_NO_SSLv3 if set.
            with socket.create_connection((ip, port), timeout=timeout) as sock:
                with ctx.wrap_socket(sock) as ssock:
                    ver = ssock.version()
                    if ver and ("SSL" in ver or ver in ("TLSv1", "TLSv1.1")):
                        concerns.append(f"Deprecated protocol accepted on port {port}: {ver}")
        except ssl.SSLError:
            pass
        except OSError:
            pass

    # Explicit TLS 1.0 / 1.1 probe using minimum/maximum version hints.
    for tls_ver, label in (
        (ssl.TLSVersion.TLSv1 if hasattr(ssl, "TLSVersion") else None, "TLS 1.0"),
        (ssl.TLSVersion.TLSv1_1 if hasattr(ssl, "TLSVersion") else None, "TLS 1.1"),
    ):
        if tls_ver is None:
            continue
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ctx.minimum_version = tls_ver
            ctx.maximum_version = tls_ver
            with socket.create_connection((ip, port), timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=ip) as ssock:
                    concerns.append(f"Deprecated protocol accepted on port {port}: {label}")
        except (ssl.SSLError, OSError):
            pass

    return concerns


# ---------------------------------------------------------------------------
# Security concern aggregation
# ---------------------------------------------------------------------------

def assess_security_concerns(
    ip: str,
    open_ports: list[int],
    timeout: float,
) -> list[str]:
    """Flag insecure management exposure without attempting exploitation."""
    concerns: list[str] = []

    for port in open_ports:
        if port in INSECURE_MGMT_PORTS:
            concerns.append(f"Port {port} open — {INSECURE_MGMT_PORTS[port]}")
        if port in DEFAULT_CRED_PORT_FLAGS:
            concerns.append(f"Port {port} — {DEFAULT_CRED_PORT_FLAGS[port]}")

    for port in open_ports:
        if port in (443, 8443, 4433, 10443):
            concerns.extend(check_deprecated_tls(ip, port, timeout))

    return concerns


# ---------------------------------------------------------------------------
# Per-host assessment pipeline
# ---------------------------------------------------------------------------

def assess_host(
    ip: str,
    timeout: int,
    use_snmp: bool,
    snmp_community: str,
    query_nvd: bool,
    nvd_max: int,
    log: Logger,
) -> DeviceFinding:
    """Run the full read-only assessment pipeline for one host."""
    finding = DeviceFinding(ip=ip, state="up")

    try:
        open_ports, nmap_banners, hostname = scan_host_ports(ip, timeout, log)
        finding.open_ports = open_ports
        finding.banners = dict(nmap_banners)
        finding.hostname = hostname

        extra_banners = grab_banners_for_host(ip, open_ports, float(timeout), log)
        finding.banners.update(extra_banners)

        if use_snmp and 161 in open_ports:
            descr = snmp_sysdescr(ip, snmp_community, float(timeout), log)
            if descr:
                finding.banners["161/snmp"] = descr

        vendor, product, version = fingerprint_device(finding.banners)
        finding.vendor = vendor
        finding.product = product
        finding.version = version

        eol_status, eol_date, eol_notes = check_eol(vendor, product, version)
        finding.eol_status = eol_status
        finding.eol_date = eol_date
        finding.eol_notes = eol_notes

        if query_nvd and (vendor or product):
            finding.cves = query_nvd_cves(vendor, product, version, nvd_max, log)

        finding.security_concerns = assess_security_concerns(ip, open_ports, float(timeout))

    except Exception as exc:
        finding.scan_errors.append(str(exc))
        log.error(f"Assessment error on {ip}: {exc}")

    return finding


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------

def print_summary(findings: list[DeviceFinding], log: Logger) -> None:
    """Print a color-free terminal summary table."""
    print()
    print("=" * 72)
    print("  NETWORK RECONNAISSANCE REPORT")
    print(f"  Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}")
    print("=" * 72)

    if not findings:
        print("  No hosts assessed.")
        return

    for f in findings:
        print()
        print(f"  Host: {f.ip}  ({f.hostname or 'no reverse DNS'})")
        print(f"    Vendor/Product : {f.vendor or 'unknown'} / {f.product or 'unknown'}")
        print(f"    Version        : {f.version or 'not detected'}")
        print(f"    Open ports     : {', '.join(str(p) for p in f.open_ports) or 'none'}")
        if f.eol_status:
            print(f"    EOL/EOS        : {f.eol_status}  (date: {f.eol_date or 'n/a'})")
            if f.eol_notes:
                print(f"    EOL notes      : {f.eol_notes}")
        if f.cves:
            print(f"    CVEs (top {len(f.cves)}):")
            for cve in f.cves[:5]:
                sev = cve.get("severity", "?")
                print(f"      - {cve.get('id', '?')} [{sev}] {cve.get('summary', '')[:80]}")
        if f.security_concerns:
            print("    Security flags :")
            for concern in f.security_concerns:
                print(f"      ! {concern}")
        if f.scan_errors:
            print("    Errors         :")
            for err in f.scan_errors:
                print(f"      * {err}")

    print()
    print("=" * 72)
    log.info(f"Assessed {len(findings)} host(s)")


def export_json(findings: list[DeviceFinding], path: Path) -> None:
    """Write full findings to JSON."""
    payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "tool": "network_recon_audit.py",
        "creator": "falconfox",
        "findings": [asdict(f) for f in findings],
    }
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def export_csv(findings: list[DeviceFinding], path: Path) -> None:
    """Write a flattened CSV summary."""
    fieldnames = [
        "ip", "hostname", "vendor", "product", "version",
        "open_ports", "eol_status", "eol_date", "eol_notes",
        "cve_count", "top_cves", "security_concerns", "scan_errors",
    ]
    with path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for f in findings:
            writer.writerow({
                "ip": f.ip,
                "hostname": f.hostname,
                "vendor": f.vendor,
                "product": f.product,
                "version": f.version,
                "open_ports": ";".join(str(p) for p in f.open_ports),
                "eol_status": f.eol_status,
                "eol_date": f.eol_date,
                "eol_notes": f.eol_notes,
                "cve_count": len(f.cves),
                "top_cves": ";".join(c["id"] for c in f.cves[:10]),
                "security_concerns": ";".join(f.security_concerns),
                "scan_errors": ";".join(f.scan_errors),
            })


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Passive network reconnaissance and vulnerability assessment. "
            "AUTHORIZED USE ONLY."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  %(prog)s 192.168.1.0/24\n"
            "  %(prog)s 10.0.0.1 -o report.json --format json -vv\n"
            "  %(prog)s 172.16.0.0/28 --no-nvd --timeout 5\n"
        ),
    )
    parser.add_argument(
        "target",
        type=validate_target,
        help="Target IP address or CIDR subnet (e.g. 192.168.1.0/24)",
    )
    parser.add_argument(
        "-o", "--output",
        type=Path,
        help="Export report to this file (.json or .csv)",
    )
    parser.add_argument(
        "--format",
        choices=("json", "csv", "both"),
        default="json",
        help="Output file format (default: json)",
    )
    parser.add_argument(
        "-v", "--verbose",
        action="count",
        default=0,
        help="-v for info, -vv for debug",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=5,
        help="Per-host timeout in seconds (default: 5)",
    )
    parser.add_argument(
        "--threads",
        type=int,
        default=4,
        help="Parallel host assessment threads (default: 4)",
    )
    parser.add_argument(
        "--no-snmp",
        action="store_true",
        help="Skip SNMP sysDescr queries",
    )
    parser.add_argument(
        "--snmp-community",
        default="public",
        help="SNMPv2c community string for read-only sysDescr (default: public)",
    )
    parser.add_argument(
        "--no-nvd",
        action="store_true",
        help="Skip NIST NVD CVE lookups (faster, offline-friendly)",
    )
    parser.add_argument(
        "--nvd-max",
        type=int,
        default=5,
        help="Maximum CVE results per host from NVD (default: 5)",
    )
    parser.add_argument(
        "--single-host",
        action="store_true",
        help="Skip ping sweep; scan the target IP directly",
    )
    parser.add_argument(
        "--confirm-auth",
        action="store_true",
        required=True,
        help="Required flag confirming you have authorization to scan this network",
    )
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    # Suppress urllib3 warnings for self-signed mgmt certs during fingerprinting.
    try:
        import urllib3
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    except ImportError:
        pass

    log = Logger(verbosity=max(1, args.verbose))

    print()
    print("=" * 72)
    print("  NETWORK RECON AUDIT — AUTHORIZED USE ONLY")
    print("  Creator: falconfox")
    print("=" * 72)
    print()

    # Resolve host list
    if args.single_host or "/" not in args.target:
        try:
            ipaddress.ip_address(args.target)
            hosts = [args.target]
            log.info(f"Single-host mode: {args.target}")
        except ValueError:
            hosts = discover_hosts(args.target, args.timeout, log)
    else:
        hosts = discover_hosts(args.target, args.timeout, log)

    if not hosts:
        log.warn("No live hosts found. Nothing to assess.")
        return 0

    findings: list[DeviceFinding] = []
    use_snmp = not args.no_snmp
    query_nvd = not args.no_nvd

    log.info(f"Assessing {len(hosts)} host(s) with {args.threads} thread(s) ...")

    with ThreadPoolExecutor(max_workers=args.threads) as pool:
        futures = {
            pool.submit(
                assess_host,
                ip,
                args.timeout,
                use_snmp,
                args.snmp_community,
                query_nvd,
                args.nvd_max,
                log,
            ): ip
            for ip in hosts
        }
        for future in as_completed(futures):
            ip = futures[future]
            try:
                findings.append(future.result())
                log.info(f"Completed: {ip}")
            except Exception as exc:
                log.error(f"Failed: {ip} — {exc}")

    findings.sort(key=lambda f: ipaddress.ip_address(f.ip))

    print_summary(findings, log)

    if args.output:
        fmt = args.format
        if fmt in ("json", "both"):
            json_path = args.output if args.output.suffix == ".json" else args.output.with_suffix(".json")
            export_json(findings, json_path)
            log.info(f"JSON report: {json_path}")
        if fmt in ("csv", "both"):
            csv_path = args.output if args.output.suffix == ".csv" else args.output.with_suffix(".csv")
            export_csv(findings, csv_path)
            log.info(f"CSV report: {csv_path}")

    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        sys.exit(130)