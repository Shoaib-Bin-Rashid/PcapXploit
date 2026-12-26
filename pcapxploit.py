#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
PcapXploit - PCAP triage helper for CTF network forensics challenges

Wraps tshark to pull cleartext logins (HTTP, FTP, SMTP), DNS names, HTTP objects,
flag-shaped strings and a few exploit signatures out of a capture, and writes
them to CSV reports. Everything it reports is a heuristic to be confirmed in Wireshark.

Developed by: Shoaib Bin Rashid (R3D_XplOiT)
Email: shoaibbinrashid11@gmail.com
LinkedIn: https://www.linkedin.com/in/shoaib-bin-rashid/
GitHub: https://github.com/Shoaib-Bin-Rashid

Copyright (c) 2025 Shoaib Bin Rashid
License: MIT License
"""

import argparse
import base64
import csv
import functools
import hashlib
import io
import json
import os
import re
import shutil
import statistics
import subprocess
import sys
import textwrap
import urllib.parse
from collections import defaultdict, Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Tuple, Optional, NamedTuple

# Optional cosmetics
try:
    from rich.console import Console
    from rich.table import Table
    from rich.progress import track
    console = Console()
except Exception:
    class DummyConsole:
        def print(self, *a, **k): print(*a)
    console = DummyConsole()
    def track(iterable, description=""):
        return iterable

# Optional better MIME typing
try:
    import magic
    HAS_MAGIC = True
except Exception:
    HAS_MAGIC = False

try:
    from scapy.all import rdpcap, IP, TCP, UDP, Raw
    HAS_SCAPY = True
except ImportError:
    HAS_SCAPY = False
import struct

# ------------------------
# File Carving Constants
# ------------------------

FILE_MAGIC_HEADERS = {
    b'\x89PNG\r\n\x1a\n': 'png',
    b'\xff\xd8\xff\xe0': 'jpg',
    b'\x50\x4b\x03\x04': 'zip',
    b'\x25\x50\x44\x46': 'pdf',
}

# ------------------------
# Enhanced Data Structures
# ------------------------

class AuthAttempt(NamedTuple):
    """Represents a single authentication attempt"""
    proto: str
    email: str
    username: str
    password: str
    frame_request: str
    frame_response: str
    tcp_stream: str
    src_ip: str
    dst_ip: str
    success: bool
    timestamp: float
    context: str

class EmailRecord(NamedTuple):
    """Represents an extracted email address"""
    email: str
    source: str  # 'http-post', 'smtp-from', 'dns-query', etc.
    frame_number: str
    tcp_stream: str
    context: str

class PasswordRecord(NamedTuple):
    """Represents an extracted password"""
    password: str
    source: str  # 'http-post', 'ftp-pass', 'json-body', etc.
    frame_number: str
    tcp_stream: str
    field_name: str  # 'password', 'pwd', 'auth_token', etc.
    context: str

class CTFAnswer(NamedTuple):
    """CTF Question-Answer pair"""
    question: str
    answer: str
    confidence: str  # HIGH, MEDIUM, LOW
    frame_reference: str
    context: str

# ------------------------
# Utilities (Enhanced)
# ------------------------

def run(cmd: List[str], capture_output=True, text=True, check=False) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=capture_output, text=text, check=check)

@functools.lru_cache(maxsize=1)
def have_tshark() -> bool:
    try:
        r = run(["tshark", "-v"])
        return r.returncode == 0 and "TShark" in r.stdout
    except Exception:
        return False

def mkdirp(p: Path):
    p.mkdir(parents=True, exist_ok=True)

def write_json(path: Path, data):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)

def write_csv(path: Path, rows: List[Dict], headers: List[str]):
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=headers)
        w.writeheader()
        for r in rows:
            w.writerow({k: r.get(k, "") for k in headers})

def sha256_of_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

PRINTABLE = set(range(32,127))
def ascii_strings(b: bytes, min_len=4) -> List[str]:
    out, cur = [], []
    for ch in b:
        if ch in PRINTABLE:
            cur.append(chr(ch))
        else:
            if len(cur) >= min_len:
                out.append("".join(cur))
            cur = []
    if len(cur) >= min_len:
        out.append("".join(cur))
    return out

B64_RE = re.compile(r"(?i)(?:[A-Za-z0-9+/]{16,}={0,2})")

def try_b64_decode(s: str, min_len: int = 16) -> Optional[bytes]:
    # Heuristic: strip whitespace and try several paddings
    t = re.sub(r"[^A-Za-z0-9+/=]", "", s)
    if len(t) < min_len:
        return None
    for pad in ("", "=", "=="):
        try:
            return base64.b64decode(t + pad, validate=False)
        except Exception:
            continue
    return None

def guess_content_type(p: Path) -> str:
    if HAS_MAGIC:
        try:
            return magic.from_file(str(p), mime=True) or ""
        except Exception:
            return ""
    # Fallback: file(1)
    try:
        r = run(["file", "--brief", "--mime-type", str(p)])
        return (r.stdout or "").strip()
    except Exception:
        return ""

def build_flag_regex(arg: Optional[str]) -> Optional[re.Pattern]:
    if not arg:
        return None
    # If it looks like a full regex (contains '{' or special chars), use as-is
    if any(ch in arg for ch in r".*+?{}[]()|\\"):
        try:
            return re.compile(arg)
        except re.error:
            console.print("[!] Invalid regex passed for flag; ignoring.")
            return None
    # Else treat as prefix, build PREFIX\{[^}]+\}
    pat = re.escape(arg) + r"\{[^}]+\}"
    return re.compile(pat)

def is_private_ip(ip: str) -> bool:
    """Check if IP is private (RFC1918)"""
    if not ip:
        return False
    return (ip.startswith("10.") or 
            ip.startswith("192.168.") or 
            any(ip.startswith(f"172.{i}.") for i in range(16, 32)))

def is_suspicious_port(port: str) -> bool:
    """Check if port is commonly used by attackers"""
    if not port or not port.isdigit():
        return False
    p = int(port)
    # Common attack/backdoor ports
    suspicious_ports = {4444, 5555, 6666, 7777, 8888, 9999, 1337, 31337, 
                       4445, 5554, 6667, 1234, 12345, 54321, 9001, 8080, 8000}
    return p in suspicious_ports

# ------------------------
# CTF Common Vulnerabilities Database
# ------------------------

CVE_PATTERNS = {
    "CVE-2014-6271": {
        "name": "Shellshock",
        "patterns": [r"\(\)\s*\{\s*:;\s*\}\s*;", r"bash_func_"],
        "description": "Bash code injection via environment variables"
    },
    "CVE-2017-5638": {
        "name": "Apache Struts RCE",
        "patterns": [r"%\{\(#", r"ognl\.OgnlContext"],
        "description": "Remote code execution in Apache Struts"
    },
    "CVE-2021-44228": {
        "name": "Log4Shell",
        "patterns": [r"\$\{jndi:"],
        "description": "Log4j remote code execution"
    },
}

# ------------------------
# Enhanced Email/Password Extractors
# ------------------------

EMAIL_REGEX = re.compile(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b')

def extract_emails_from_text(text: str, source: str, frame_number: str, tcp_stream: str) -> List[EmailRecord]:
    """Extract email addresses from arbitrary text"""
    emails = []
    for match in EMAIL_REGEX.finditer(text):
        email = match.group(0).lower()
        emails.append(EmailRecord(
            email=email,
            source=source,
            frame_number=frame_number,
            tcp_stream=tcp_stream,
            context=text[max(0, match.start()-20):match.end()+20]
        ))
    return emails

def extract_emails_from_http_post(post_data: str, frame_number: str, tcp_stream: str) -> List[EmailRecord]:
    """Extract emails from HTTP POST data (URL-encoded, JSON, multipart)"""
    emails = []
    
    # URL-encoded forms
    try:
        parsed = urllib.parse.parse_qs(post_data)
        for key, values in parsed.items():
            if any(term in key.lower() for term in ['email', 'user', 'login', 'account']):
                for value in values:
                    if EMAIL_REGEX.match(value):
                        emails.append(EmailRecord(
                            email=value.lower(),
                            source='http-post-urlencoded',
                            frame_number=frame_number,
                            tcp_stream=tcp_stream,
                            context=f"{key}={value}"
                        ))
    except Exception:
        pass
    
    # JSON data
    try:
        if post_data.strip().startswith(('{', '[')):
            data = json.loads(post_data)
            emails.extend(extract_emails_from_json(data, frame_number, tcp_stream))
    except Exception:
        pass
    
    # Fallback: regex search in raw data
    emails.extend(extract_emails_from_text(post_data, 'http-post-raw', frame_number, tcp_stream))
    
    return emails

def extract_emails_from_json(data, frame_number: str, tcp_stream: str, path: str = "") -> List[EmailRecord]:
    """Recursively extract emails from JSON structures"""
    emails = []
    
    if isinstance(data, dict):
        for key, value in data.items():
            current_path = f"{path}.{key}" if path else key
            if isinstance(value, str) and EMAIL_REGEX.match(value):
                emails.append(EmailRecord(
                    email=value.lower(),
                    source='json-field',
                    frame_number=frame_number,
                    tcp_stream=tcp_stream,
                    context=f"{current_path}={value}"
                ))
            elif isinstance(value, (dict, list)):
                emails.extend(extract_emails_from_json(value, frame_number, tcp_stream, current_path))
    elif isinstance(data, list):
        for i, item in enumerate(data):
            current_path = f"{path}[{i}]" if path else f"[{i}]"
            if isinstance(item, str) and EMAIL_REGEX.match(item):
                emails.append(EmailRecord(
                    email=item.lower(),
                    source='json-array',
                    frame_number=frame_number,
                    tcp_stream=tcp_stream,
                    context=f"{current_path}={item}"
                ))
            elif isinstance(item, (dict, list)):
                emails.extend(extract_emails_from_json(item, frame_number, tcp_stream, current_path))
    
    return emails

# ------------------------
# Enhanced Password Extractors
# ------------------------

PASSWORD_FIELDS = [
    'password', 'pass', 'pwd', 'passwd', 'secret', 'key', 'token', 
    'auth_token', 'access_token', 'api_key', 'credentials', 'cred',
    'auth', 'authentication', 'login_password', 'user_pass', 'passphrase',
    'apikey', 'api-key', 'authorization', 'bearer', 'session_token'
]

def extract_passwords_from_http_post(post_data: str, frame_number: str, tcp_stream: str) -> List[PasswordRecord]:
    """Extract passwords from HTTP POST data"""
    passwords = []
    
    # URL-encoded forms
    try:
        parsed = urllib.parse.parse_qs(post_data)
        for key, values in parsed.items():
            if any(term in key.lower() for term in PASSWORD_FIELDS):
                for value in values:
                    if len(value) > 0:  # Any non-empty password candidate
                        passwords.append(PasswordRecord(
                            password=value,
                            source='http-post-urlencoded',
                            frame_number=frame_number,
                            tcp_stream=tcp_stream,
                            field_name=key,
                            context=f"{key}={value}"
                        ))
    except Exception:
        pass
    
    # JSON data
    try:
        if post_data.strip().startswith(('{', '[')):
            data = json.loads(post_data)
            passwords.extend(extract_passwords_from_json(data, frame_number, tcp_stream))
    except Exception:
        pass
    
    return passwords

USERNAME_FIELDS = {'username', 'user', 'login', 'uname', 'userid', 'user_id', 'user_name', 'account', 'email'}

def extract_username_from_http_post(post_data: str) -> str:
    """Return the first username-like field of a form or JSON body, or ''"""
    fields = {}
    try:
        if post_data.strip().startswith('{'):
            fields = json.loads(post_data)
        else:
            fields = {k: v[0] for k, v in urllib.parse.parse_qs(post_data).items()}
    except ValueError:
        pass
    for key, value in fields.items():
        if key.lower() in USERNAME_FIELDS and isinstance(value, str):
            return value
    return ""

def extract_passwords_from_json(data, frame_number: str, tcp_stream: str, path: str = "") -> List[PasswordRecord]:
    """Recursively extract passwords from JSON structures"""
    passwords = []
    
    if isinstance(data, dict):
        for key, value in data.items():
            current_path = f"{path}.{key}" if path else key
            if isinstance(value, str) and any(term in key.lower() for term in PASSWORD_FIELDS):
                passwords.append(PasswordRecord(
                    password=value,
                    source='json-field',
                    frame_number=frame_number,
                    tcp_stream=tcp_stream,
                    field_name=key,
                    context=f"{current_path}={value}"
                ))
            elif isinstance(value, (dict, list)):
                passwords.extend(extract_passwords_from_json(value, frame_number, tcp_stream, current_path))
    elif isinstance(data, list):
        for i, item in enumerate(data):
            current_path = f"{path}[{i}]" if path else f"[{i}]"
            if isinstance(item, (dict, list)):
                passwords.extend(extract_passwords_from_json(item, frame_number, tcp_stream, current_path))
    
    return passwords

# ------------------------
# TShark helpers (Enhanced)
# ------------------------

def tshark_fields(pcap: Path, display_filter: str, fields: List[str], extra: List[str]=None) -> List[Dict[str,str]]:
    """
    Returns list of dicts for requested fields (one row per matching packet).
    """
    if not have_tshark():
        return []
    cmd = ["tshark", "-r", str(pcap), "-Y", display_filter, "-T", "fields"]
    for f in fields:
        cmd += ["-e", f]
    # Output formatting
    cmd += ["-E", "separator=,", "-E", "quote=d", "-E", "occurrence=f"]
    if extra:
        cmd += extra
    r = run(cmd)
    if r.returncode != 0:
        return []
    rows = []
    lines = r.stdout.splitlines()
    for line in lines:
        parts = parse_csv_line(line)
        d = {}
        for i,f in enumerate(fields):
            d[f] = parts[i] if i < len(parts) else ""
        rows.append(d)
    return rows

def parse_csv_line(line: str) -> List[str]:
    # Quotes are double-quotes from tshark; keep minimal parsing
    out, cur, inq = [], [], False
    i = 0
    while i < len(line):
        ch = line[i]
        if ch == '"':
            if inq and i+1 < len(line) and line[i+1] == '"':
                cur.append('"'); i += 1
            else:
                inq = not inq
        elif ch == ',' and not inq:
            out.append("".join(cur)); cur = []
        else:
            cur.append(ch)
        i += 1
    out.append("".join(cur))
    return out

def tshark_export_objects(pcap: Path, proto: str, outdir: Path) -> List[Path]:
    """
    Uses TShark's --export-objects to dump files for http/smb/tftp/imf.
    """
    if not have_tshark():
        return []
    mkdirp(outdir)
    cmd = ["tshark", "-r", str(pcap), "--export-objects", f"{proto},{str(outdir)}"]
    r = run(cmd)
    # TShark writes files directly; gather them
    files = sorted(outdir.glob("*"))
    return files

def carve_files_from_pcap(pcap: Path, outdir: Path) -> List[Dict]:
    """Carve files from raw packet data using magic numbers."""
    if not HAS_SCAPY:
        console.print("[!] Scapy not installed. Skipping file carving. Try: pip install scapy")
        return []

    console.print("[+] 🥩 Starting raw file carving (experimental)... This may take a while.")
    
    try:
        packets = rdpcap(str(pcap))
    except Exception as e:
        console.print(f"[!] Scapy could not read PCAP file: {e}")
        return []

    # Join the segments of each TCP direction in sequence order (retransmissions dropped)
    tcp_segments = defaultdict(dict)
    for packet in packets:
        if IP in packet and TCP in packet and Raw in packet:
            direction = (packet[IP].src, packet[IP].dst, packet[TCP].sport, packet[TCP].dport)
            tcp_segments[direction].setdefault(packet[TCP].seq, packet[Raw].load)

    found_files = []
    all_data = [b"".join(load for _, load in sorted(segments.items()))
                for segments in tcp_segments.values()]

    # Also check raw UDP payloads
    for packet in packets:
        if UDP in packet and Raw in packet:
            all_data.append(packet[Raw].load)

    for i, data in enumerate(track(all_data, description="Carving files...")):
        for magic_header, ext in FILE_MAGIC_HEADERS.items():
            offset = 0
            while True:
                start = data.find(magic_header, offset)
                if start == -1:
                    break

                # Heuristics to find file end
                end = -1
                if ext == 'png':
                    end = data.find(b'IEND\xae\x42\x60\x82', start)
                    if end != -1:
                        end += 8
                elif ext == 'jpg':
                    end = data.find(b'\xff\xd9', start)
                    if end != -1:
                        end += 2
                elif ext == 'zip':
                    # Look for End of Central Directory record
                    end = data.find(b'\x50\x4b\x05\x06', start)
                    if end != -1:
                        # The end of the zip file is the end of the EOCD record, which is 22 bytes long
                        end += 22
                elif ext == 'pdf':
                    end = data.find(b'%%EOF', start)
                    if end != -1:
                        end += 5

                if end != -1:
                    file_data = data[start:end]
                    file_hash = hashlib.sha256(file_data).hexdigest()[:16]
                    filename = f"carved_{i}_{start}_{file_hash}.{ext}"
                    filepath = outdir / filename
                    
                    with open(filepath, "wb") as f:
                        f.write(file_data)
                    
                    found_files.append({
                        "filename": filename,
                        "type": ext,
                        "size": len(file_data),
                        "source_stream": f"stream_{i}",
                        "start_offset": start,
                        "end_offset": end
                    })
                    offset = end
                else:
                    offset = start + 1 # Move to the next byte to continue searching

    if found_files:
        console.print(f"[+] 🥩 Carved {len(found_files)} hidden files.")
    
    return found_files

# ------------------------
# CTF-Specific Analysis Functions
# ------------------------

def identify_attacker_victim(packet_stats: Dict, auth_attempts: List[AuthAttempt], 
                           port_scans: List, dns_queries: List[Dict]) -> Tuple[str, str]:
    """Smart attacker/victim identification for CTF scenarios"""
    
    # Heuristic 1: Private vs Public IP analysis
    ip_stats = defaultdict(lambda: {"packets": 0, "is_private": False, "suspicious_activity": 0})
    
    for ip, count in packet_stats.items():
        if ip:
            ip_stats[ip]["packets"] = count
            ip_stats[ip]["is_private"] = is_private_ip(ip)
    
    # Heuristic 2: Failed authentication attempts (likely attacker source)
    for attempt in auth_attempts:
        if not attempt.success and attempt.src_ip:
            ip_stats[attempt.src_ip]["suspicious_activity"] += 2
        if attempt.success and attempt.dst_ip:
            # Successful login destination is likely victim
            ip_stats[attempt.dst_ip]["suspicious_activity"] -= 1
    
    # Heuristic 3: Port scanning activity
    for scan in port_scans:
        scanner = scan.get("scanner", "")
        if scanner:
            ip_stats[scanner]["suspicious_activity"] += 5
    
    # Heuristic 4: DNS queries from private IPs (likely victims)
    for query in dns_queries:
        src = query.get("ip.src", "")
        if src and is_private_ip(src):
            ip_stats[src]["suspicious_activity"] -= 1
    
    # Score and identify
    scored_ips = []
    for ip, stats in ip_stats.items():
        if stats["packets"] > 10:  # Minimum activity threshold
            score = stats["suspicious_activity"]
            if stats["is_private"]:
                score -= 2  # Private IPs less likely to be attackers
            scored_ips.append((ip, score, stats))
    
    scored_ips.sort(key=lambda x: x[1], reverse=True)
    
    # Only name an attacker when something suspicious was actually seen
    attacker_ip = scored_ips[0][0] if scored_ips and scored_ips[0][1] > 0 else ""
    victim_ip = ""
    
    # Find victim (private IP with low suspicion score)
    for ip, score, stats in reversed(scored_ips):
        if stats["is_private"] and score < 0:
            victim_ip = ip
            break
    
    # Fallback: most active private IP is victim
    if not victim_ip:
        private_ips = [(ip, stats["packets"]) for ip, _, stats in scored_ips if stats["is_private"]]
        if private_ips:
            victim_ip = max(private_ips, key=lambda x: x[1])[0]
    
    return attacker_ip, victim_ip

def detect_port_scans(ip_port_data: List[Dict], threshold: int = 10) -> List[Dict]:
    """Enhanced port scan detection"""
    scans = defaultdict(lambda: defaultdict(set))  # src -> dst -> ports
    seen_flows = set()
    
    for row in ip_port_data:
        src = row.get("ip.src", "")
        dst = row.get("ip.dst", "")
        src_port = row.get("tcp.srcport") or row.get("udp.srcport", "")
        dst_port = row.get("tcp.dstport") or row.get("udp.dstport", "")
        
        if src and dst and dst_port:
            # A packet answering an earlier one is a reply, not a probe
            if (dst, dst_port, src, src_port) in seen_flows:
                continue
            seen_flows.add((src, src_port, dst, dst_port))
            scans[src][dst].add(dst_port)
    
    scan_results = []
    for src, targets in scans.items():
        for dst, ports in targets.items():
            if len(ports) >= threshold:
                scan_results.append({
                    "scanner": src,
                    "target": dst,
                    "ports": ",".join(sorted(ports)),
                    "port_count": len(ports),
                    "scan_type": "vertical" if len(ports) > 50 else "targeted"
                })
    
    return sorted(scan_results, key=lambda x: x["port_count"], reverse=True)

def analyze_attack_timeline(auth_attempts: List[AuthAttempt], packet_times: Dict) -> List[Dict]:
    """Create attack timeline for CTF analysis"""
    timeline = []
    
    for attempt in auth_attempts:
        frame_num = attempt.frame_request
        timestamp = packet_times.get(frame_num.split(",")[0], 0)
        
        timeline.append({
            "timestamp": timestamp,
            "frame": frame_num,
            "event_type": "authentication",
            "protocol": attempt.proto,
            "src_ip": attempt.src_ip,
            "dst_ip": attempt.dst_ip,
            "success": attempt.success,
            "details": f"{attempt.username}:{attempt.password}",
            "context": attempt.context
        })
    
    return sorted(timeline, key=lambda x: float(x["timestamp"] or 0))

def detect_cves(payloads: List[str], http_data: List[Dict], payload_frames: List[str]) -> List[Dict]:
    """Detect CVE patterns in network traffic"""
    cve_findings = []
    
    # Check HTTP traffic for CVE patterns
    for row in http_data:
        uri = row.get("http.request.uri", "")
        user_agent = row.get("http.user_agent", "")
        data = f"{uri} {user_agent}"
        
        for cve_id, cve_info in CVE_PATTERNS.items():
            for pattern in cve_info["patterns"]:
                if re.search(pattern, data, re.IGNORECASE):
                    cve_findings.append({
                        "cve_id": cve_id,
                        "name": cve_info["name"],
                        "description": cve_info["description"],
                        "frame": row.get("frame.number", ""),
                        "src_ip": row.get("ip.src", ""),
                        "dst_ip": row.get("ip.dst", ""),
                        "evidence": pattern,
                        "context": data[:200]
                    })
    
    # Check raw payloads
    for i, payload in enumerate(payloads):
        for cve_id, cve_info in CVE_PATTERNS.items():
            for pattern in cve_info["patterns"]:
                if re.search(pattern, payload, re.IGNORECASE):
                    cve_findings.append({
                        "cve_id": cve_id,
                        "name": cve_info["name"],
                        "description": cve_info["description"],
                        "frame": payload_frames[i],
                        "src_ip": "",
                        "dst_ip": "",
                        "evidence": pattern,
                        "context": payload[:200]
                    })
    
    return cve_findings

def generate_ctf_answers(pcap: Path, auth_attempts: List[AuthAttempt], 
                        port_scans: List[Dict], packet_stats: Dict,
                        cve_findings: List[Dict], flags_found: List[Dict],
                        timeline: List[Dict]) -> List[CTFAnswer]:
    """Generate answers to common CTF questions"""
    answers = []
    
    # Identify attacker and victim
    attacker_ip, victim_ip = identify_attacker_victim(packet_stats, auth_attempts, port_scans, [])
    
    # Question 1: Attacker IP
    if attacker_ip:
        confidence = "HIGH" if any(attempt.src_ip == attacker_ip and not attempt.success 
                                 for attempt in auth_attempts) else "MEDIUM"
        answers.append(CTFAnswer(
            question="What is the attacker's IP address?",
            answer=attacker_ip,
            confidence=confidence,
            frame_reference="Multiple frames",
            context="Identified through failed authentication attempts and suspicious activity"
        ))
    
    # Question 2: Victim IP  
    if victim_ip:
        answers.append(CTFAnswer(
            question="What is the victim's IP address?",
            answer=victim_ip,
            confidence="HIGH" if is_private_ip(victim_ip) else "MEDIUM",
            frame_reference="Multiple frames",
            context="Identified as target of attacks and private IP space"
        ))
    
    # Question 3: Attack ports used
    attack_ports = set()
    for attempt in auth_attempts:
        if attempt.src_ip == attacker_ip:
            # Extract port from context or stream analysis
            if "ssh" in attempt.proto.lower():
                attack_ports.add("22")
            elif "ftp" in attempt.proto.lower():
                attack_ports.add("21")
            elif "http" in attempt.proto.lower():
                attack_ports.add("80")
            elif "smtp" in attempt.proto.lower():
                attack_ports.add("25")
    
    for scan in port_scans:
        if scan["scanner"] == attacker_ip:
            suspicious_ports = [p for p in scan["ports"].split(",") if is_suspicious_port(p)]
            attack_ports.update(suspicious_ports)
    
    if attack_ports:
        answers.append(CTFAnswer(
            question="What port(s) did the attacker use?",
            answer=",".join(sorted(attack_ports)),
            confidence="HIGH",
            frame_reference="Authentication and scan frames",
            context="Ports used in attack activities"
        ))
    
    # Question 4: Successful credentials
    successful_creds = [attempt for attempt in auth_attempts if attempt.success]
    if successful_creds:
        cred = successful_creds[0]  # First successful login
        answers.append(CTFAnswer(
            question="What credentials were successfully used?",
            answer=f"{cred.username}:{cred.password}",
            confidence="HIGH",
            frame_reference=f"{cred.frame_request}-{cred.frame_response}",
            context=f"Successful {cred.proto} authentication"
        ))
        
        answers.append(CTFAnswer(
            question="What is the attacker's username?",
            answer=cred.username,
            confidence="HIGH",
            frame_reference=cred.frame_request,
            context=f"Username from successful login"
        ))
    
    # Question 5: CVEs detected
    if cve_findings:
        cve_list = list(set(finding["cve_id"] for finding in cve_findings))
        answers.append(CTFAnswer(
            question="What CVE(s) were exploited?",
            answer=",".join(cve_list),
            confidence="MEDIUM",
            frame_reference=",".join(f["frame"] for f in cve_findings[:3]),
            context=f"Pattern matching detected: {', '.join(f['name'] for f in cve_findings[:3])}"
        ))
    
    # Question 6: Flags found
    if flags_found:
        flag_values = [f["match"] for f in flags_found if "match" in f] + [f["flag"] for f in flags_found if "flag" in f]
        answers.append(CTFAnswer(
            question="What flag(s) were captured?",
            answer=",".join(flag_values),
            confidence="HIGH",
            frame_reference=",".join(f.get("frame", "") for f in flags_found),
            context="Flag patterns detected in traffic"
        ))
    
    # Question 7: Attack start time
    if timeline:
        first_attack = timeline[0]
        answers.append(CTFAnswer(
            question="When did the attack start?",
            answer=f"Frame {first_attack['frame']} at timestamp {first_attack['timestamp']}",
            confidence="HIGH",
            frame_reference=first_attack['frame'],
            context="First malicious activity detected"
        ))
    
    # Question 8: Number of failed login attempts
    failed_attempts = len([a for a in auth_attempts if not a.success])
    if failed_attempts > 0:
        answers.append(CTFAnswer(
            question="How many failed login attempts were made?",
            answer=str(failed_attempts),
            confidence="HIGH",
            frame_reference="Multiple authentication frames",
            context="Count of unsuccessful authentication attempts"
        ))
    
    # Question 9: Port scan details
    if port_scans:
        scan = port_scans[0]  # Largest scan
        answers.append(CTFAnswer(
            question="How many ports were scanned?",
            answer=str(scan["port_count"]),
            confidence="HIGH",
            frame_reference="Port scan frames",
            context=f"Scan from {scan['scanner']} to {scan['target']}"
        ))
    
    return answers

# ------------------------
# Enhanced Authentication Tracking
# ------------------------

def track_http_auth(pcap: Path, http_reqs: List[Dict], http_resps: List[Dict]) -> List[AuthAttempt]:
    """Track HTTP authentication attempts and correlate with responses"""
    attempts = []
    
    # Get HTTP POST data for form-based logins
    post_fields = ["frame.number", "ip.src", "ip.dst", "tcp.stream", "http.file_data", "http.request.method"]
    post_data = tshark_fields(pcap, "http.request.method == POST", post_fields)
    
    # Build response map for correlation
    response_map = {}
    for resp in http_resps:
        stream = resp.get("tcp.stream", "")
        if stream:
            if stream not in response_map:
                response_map[stream] = []
            response_map[stream].append(resp)
    
    # Process HTTP Basic Auth
    for req in http_reqs:
        auth = req.get("http.authorization", "") or ""
        if auth.lower().startswith("basic "):
            enc = auth.split(None, 1)[1]
            raw = try_b64_decode(enc, min_len=4)
            if raw:
                try:
                    pair = raw.decode(errors="ignore")
                    if ":" in pair:
                        username, password = pair.split(":", 1)
                        email = username if "@" in username else ""
                        
                        # Find corresponding response
                        stream = req.get("tcp.stream", "")
                        success = False
                        resp_frame = ""
                        
                        if stream in response_map:
                            # Find response after this request
                            req_frame = int(req.get("frame.number", "0"))
                            for resp in response_map[stream]:
                                resp_frame_num = int(resp.get("frame.number", "0"))
                                if resp_frame_num > req_frame:
                                    resp_frame = resp.get("frame.number", "")
                                    code = resp.get("http.response.code", "")
                                    success = code in ["200", "302", "301"]
                                    break
                        
                        attempts.append(AuthAttempt(
                            proto="http-basic",
                            email=email,
                            username=username,
                            password=password,
                            frame_request=req.get("frame.number", ""),
                            frame_response=resp_frame,
                            tcp_stream=req.get("tcp.stream", ""),
                            src_ip=req.get("ip.src", ""),
                            dst_ip=req.get("ip.dst", ""),
                            success=success,
                            timestamp=0.0,
                            context=f"HTTP Basic Auth"
                        ))
                except Exception:
                    continue
    
    # Process HTTP POST form data
    for post in post_data:
        file_data = post.get("http.file_data", "")
        if not file_data:
            continue
            
        try:
            # Try to decode if it's hex-encoded
            if all(c in '0123456789abcdefABCDEF:' for c in file_data):
                hex_clean = file_data.replace(":", "")
                if len(hex_clean) % 2 == 0:
                    file_data = bytes.fromhex(hex_clean).decode(errors="ignore")
        except Exception:
            pass
        
        # Extract emails and passwords from POST data
        emails = extract_emails_from_http_post(file_data, post.get("frame.number", ""), post.get("tcp.stream", ""))
        passwords = extract_passwords_from_http_post(file_data, post.get("frame.number", ""), post.get("tcp.stream", ""))
        
        # One identity per distinct email, or the plain username field if there is no email
        identities = [(e, e.split("@")[0]) for e in dict.fromkeys(rec.email for rec in emails)]
        if not identities:
            identities = [("", extract_username_from_http_post(file_data))]
        
        # Create auth attempts from combinations
        stream = post.get("tcp.stream", "")
        for email, username in identities:
            for pass_rec in passwords:
                # Find corresponding response
                success = False
                resp_frame = ""
                
                if stream in response_map:
                    req_frame = int(post.get("frame.number", "0"))
                    for resp in response_map[stream]:
                        resp_frame_num = int(resp.get("frame.number", "0"))
                        if resp_frame_num > req_frame:
                            resp_frame = resp.get("frame.number", "")
                            code = resp.get("http.response.code", "")
                            success = code in ["200", "302", "301"]
                            break
                
                attempts.append(AuthAttempt(
                    proto="http-post",
                    email=email,
                    username=username,
                    password=pass_rec.password,
                    frame_request=post.get("frame.number", ""),
                    frame_response=resp_frame,
                    tcp_stream=post.get("tcp.stream", ""),
                    src_ip=post.get("ip.src", ""),
                    dst_ip=post.get("ip.dst", ""),
                    success=success,
                    timestamp=0.0,
                    context=f"HTTP POST: {pass_rec.field_name}={pass_rec.password}"
                ))
    
    return attempts

def track_ftp_auth(pcap: Path) -> List[AuthAttempt]:
    """Track FTP authentication attempts"""
    attempts = []
    ftp_fields = ["frame.number", "ip.src", "ip.dst", "tcp.stream", "ftp.request.command", "ftp.request.arg", "ftp.response.code", "ftp.response.arg"]
    ftp_data = tshark_fields(pcap, "ftp", ftp_fields)
    
    ftp_sessions = defaultdict(dict)
    for row in ftp_data:
        stream = row.get("tcp.stream", "")
        cmd = (row.get("ftp.request.command") or "").upper()
        
        if cmd == "USER":
            ftp_sessions[stream]["user"] = row.get("ftp.request.arg", "")
            ftp_sessions[stream]["user_frame"] = row.get("frame.number", "")
            ftp_sessions[stream]["src"] = row.get("ip.src", "")
            ftp_sessions[stream]["dst"] = row.get("ip.dst", "")
        elif cmd == "PASS":
            ftp_sessions[stream]["pass"] = row.get("ftp.request.arg", "")
            ftp_sessions[stream]["pass_frame"] = row.get("frame.number", "")
        elif row.get("ftp.response.code") == "230":
            ftp_sessions[stream]["success"] = True
            ftp_sessions[stream]["success_frame"] = row.get("frame.number", "")
        elif row.get("ftp.response.code") in ["530", "331"]:
            ftp_sessions[stream]["success"] = False
            ftp_sessions[stream]["fail_frame"] = row.get("frame.number", "")
    
    for stream, session in ftp_sessions.items():
        if "user" in session and "pass" in session:
            username = session.get("user", "")
            password = session.get("pass", "")
            email = username if "@" in username else ""
            
            success = session.get("success", False)
            resp_frame = session.get("success_frame" if success else "fail_frame", "")
            
            attempts.append(AuthAttempt(
                proto="ftp",
                email=email,
                username=username,
                password=password,
                frame_request=f"{session.get('user_frame', '')},{session.get('pass_frame', '')}",
                frame_response=resp_frame,
                tcp_stream=stream,
                src_ip=session.get("src", ""),
                dst_ip=session.get("dst", ""),
                success=success,
                timestamp=0.0,
                context=f"FTP USER/PASS"
            ))
    
    return attempts

def track_smtp_auth(pcap: Path) -> List[AuthAttempt]:
    """Track SMTP authentication attempts"""
    attempts = []
    smtp_fields = ["frame.number", "ip.src", "ip.dst", "tcp.stream", "smtp.req.parameter", "smtp.response.code", "smtp.req.command", "smtp.rsp.parameter"]
    smtp_data = tshark_fields(pcap, "smtp", smtp_fields)
    
    smtp_sessions = defaultdict(dict)
    
    for row in smtp_data:
        stream = row.get("tcp.stream", "")
        cmd = (row.get("smtp.req.command") or "").upper()
        param = row.get("smtp.req.parameter", "") or ""
        
        if "AUTH" in cmd or param.upper().startswith("AUTH"):
            # Extract AUTH data
            b64_data = param.split()[-1] if " " in param else param
            raw = try_b64_decode(b64_data, min_len=4)
            if raw:
                try:
                    decoded = raw.decode(errors="ignore")
                    if "\x00" in decoded:
                        parts = decoded.split("\x00")
                        if len(parts) >= 3:
                            username, password = parts[1], parts[2]
                        else:
                            username, password = parts[0], parts[1] if len(parts) > 1 else ""
                    else:
                        # Plain format
                        if ":" in decoded:
                            username, password = decoded.split(":", 1)
                        else:
                            username, password = decoded, ""
                    
                    smtp_sessions[stream] = {
                        "username": username,
                        "password": password,
                        "auth_frame": row.get("frame.number", ""),
                        "src": row.get("ip.src", ""),
                        "dst": row.get("ip.dst", "")
                    }
                except Exception:
                    continue
        
        elif row.get("smtp.response.code") == "235":
            if stream in smtp_sessions:
                smtp_sessions[stream]["success"] = True
                smtp_sessions[stream]["success_frame"] = row.get("frame.number", "")
        elif row.get("smtp.response.code") in ["535", "334"]:
            if stream in smtp_sessions:
                smtp_sessions[stream]["success"] = False
                smtp_sessions[stream]["fail_frame"] = row.get("frame.number", "")
    
    for stream, session in smtp_sessions.items():
        if "username" in session and "password" in session:
            username = session.get("username", "")
            password = session.get("password", "")
            email = username if "@" in username else ""
            
            success = session.get("success", False)
            resp_frame = session.get("success_frame" if success else "fail_frame", "")
            
            attempts.append(AuthAttempt(
                proto="smtp",
                email=email,
                username=username,
                password=password,
                frame_request=session.get("auth_frame", ""),
                frame_response=resp_frame,
                tcp_stream=stream,
                src_ip=session.get("src", ""),
                dst_ip=session.get("dst", ""),
                success=success,
                timestamp=0.0,
                context="SMTP AUTH"
            ))
    
    return attempts

# ------------------------
# Main Analysis Pipeline
# ------------------------

def analyze(pcap: Path, outdir: Path, flag_pat: Optional[re.Pattern], do_exports: bool, do_carve: bool, quick: bool = False):
    """Run every extractor on the capture and write the reports"""
    start = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    
    # Prepare folders
    paths = {
        "meta": outdir/"00_meta",
        "dns": outdir/"10_dns", 
        "http": outdir/"20_http",
        "creds": outdir/"30_creds",
        "files": outdir/"40_files",
        "hidden": outdir/"41_hidden",
        "anom": outdir/"70_anomalies",
        "answers": outdir/"80_answers",
        "flags": outdir/"90_flags",
    }
    for p in paths.values(): mkdirp(p)
    
    console.print("[+] 🚀 CTF-Optimized PCAP Analysis Starting...")
    
    # Basic packet index with timestamps
    console.print("[+] Indexing packets & building timeline...")
    fields = ["frame.number","frame.time_epoch","frame.len","frame.protocols",
              "ip.src","ip.dst","tcp.srcport","tcp.dstport","udp.srcport","udp.dstport",
              "tcp.stream","udp.stream"]
    idx = tshark_fields(pcap, "frame.number >= 0", fields)
    if have_tshark() and not idx:
        console.print(f"[!] TShark could not read any packet from {pcap}")
        sys.exit(1)
    write_csv(paths["meta"]/"packets_index.csv", idx, fields)
    
    # Build packet statistics and time map
    packet_stats = Counter()
    packet_times = {}
    for row in idx:
        src = row.get("ip.src", "")
        dst = row.get("ip.dst", "")
        if src: packet_stats[src] += 1
        if dst: packet_stats[dst] += 1
        frame_num = row.get("frame.number", "")
        timestamp = row.get("frame.time_epoch", "")
        if frame_num and timestamp:
            packet_times[frame_num] = timestamp
    
    # HTTP data extraction
    console.print("[+] Extracting HTTP traffic...")
    http_req_fields = ["frame.number","ip.src","ip.dst","tcp.stream","http.request.method","http.host","http.request.uri","http.user_agent","http.authorization"]
    http_res_fields = ["frame.number","ip.src","ip.dst","tcp.stream","http.response.code","http.server"]
    http_reqs = tshark_fields(pcap, "http.request", http_req_fields)
    http_resps = tshark_fields(pcap, "http.response", http_res_fields)
    write_csv(paths["http"]/"http_requests.csv", http_reqs, http_req_fields)
    write_csv(paths["http"]/"http_responses.csv", http_resps, http_res_fields)
    
    # DNS queries
    console.print("[+] Analyzing DNS traffic...")
    dns_fields = ["frame.number","ip.src","ip.dst","dns.qry.name","dns.a"]
    dns_data = tshark_fields(pcap, "dns", dns_fields)
    write_csv(paths["dns"]/"dns_queries.csv", dns_data, dns_fields)
    
    # Enhanced credential tracking
    console.print("[+] 🔍 Advanced credential extraction & analysis...")
    
    all_auth_attempts = []
    all_emails = []
    all_passwords = []
    
    # Track authentication across protocols
    console.print("[+] Tracking HTTP authentication...")
    http_attempts = track_http_auth(pcap, http_reqs, http_resps)
    all_auth_attempts.extend(http_attempts)
    
    console.print("[+] Tracking FTP authentication...")
    ftp_attempts = track_ftp_auth(pcap)
    all_auth_attempts.extend(ftp_attempts)
    
    console.print("[+] Tracking SMTP authentication...")
    smtp_attempts = track_smtp_auth(pcap)
    all_auth_attempts.extend(smtp_attempts)
    
    # Extract emails from various sources
    console.print("[+] Comprehensive email extraction...")
    
    # SMTP traffic
    smtp_fields = ["frame.number","ip.src","ip.dst","tcp.stream","smtp.req.parameter"]
    smtp_data = tshark_fields(pcap, "smtp", smtp_fields)
    for row in smtp_data:
        # MAIL FROM / RCPT TO addresses are in the request parameter
        param = row.get("smtp.req.parameter", "")
        if param:
            all_emails.extend(extract_emails_from_text(param, "smtp", row.get("frame.number", ""), row.get("tcp.stream", "")))
    
    # Extract passwords from payload data
    console.print("[+] Deep payload password extraction...")
    data_fields = ["frame.number", "tcp.stream", "frame.protocols", "data.data", "tcp.payload", "udp.payload"]
    data_rows = tshark_fields(pcap, "data || tcp.len > 0 || udp", data_fields)
    
    payloads_text = []
    payload_frames = []
    flag_texts = []  # (frame, text) of every TCP/UDP payload, decoded or not
    for row in data_rows:
        hex_data = (row.get("data.data") or row.get("tcp.payload") or row.get("udp.payload", "")).replace(":", "")
        if hex_data:
            try:
                payload = bytes.fromhex(hex_data)
                text_data = "".join(ascii_strings(payload, min_len=4))
                flag_texts.append((row.get("frame.number", ""), text_data))
                # Passwords and signatures: only payloads tshark could not decode;
                # decoded protocols are handled above
                if row.get("frame.protocols", "").split(":")[-1] not in ("data", "tcp", "udp"):
                    continue
                payloads_text.append(text_data)
                payload_frames.append(row.get("frame.number", ""))
                
                # Look for password patterns
                for pwd_field in PASSWORD_FIELDS:
                    pattern = rf"{re.escape(pwd_field)}\s*[:=]\s*([^\s&;\"'<>]+)"
                    matches = re.finditer(pattern, text_data, re.IGNORECASE)
                    for match in matches:
                        password = match.group(1)
                        if len(password) > 2:
                            all_passwords.append(PasswordRecord(
                                password=password,
                                source="payload-scan",
                                frame_number=row.get("frame.number", ""),
                                tcp_stream=row.get("tcp.stream", ""),
                                field_name=pwd_field,
                                context=match.group(0)
                            ))
            except Exception:
                continue
    
    # Port scan detection
    console.print("[+] Detecting port scans & attack patterns...")
    port_scans = detect_port_scans(idx, threshold=10)
    
    # CVE detection
    console.print("[+] Scanning for CVE patterns...")
    cve_findings = detect_cves(payloads_text, http_reqs, payload_frames)
    
    # Flag hunting
    flags_found = []
    if flag_pat:
        console.print("[+] 🏁 Hunting for flags...")
        
        # Search in HTTP traffic
        for req in http_reqs:
            uri = req.get("http.request.uri", "")
            if uri and flag_pat.search(uri):
                for match in flag_pat.finditer(uri):
                    flags_found.append({
                        "flag": match.group(0),
                        "source": "http-uri",
                        "frame": req.get("frame.number", ""),
                        "context": uri
                    })
        
        # Search in payload data
        seen = {(f["flag"], f["frame"]) for f in flags_found}
        for frame, payload in flag_texts:
            for match in flag_pat.finditer(payload):
                if (match.group(0), frame) in seen:
                    continue
                seen.add((match.group(0), frame))
                flags_found.append({
                    "flag": match.group(0),
                    "source": "payload",
                    "frame": frame,
                    "context": payload[max(0, match.start()-50):match.end()+50]
                })
    
    # Build attack timeline
    console.print("[+] Building attack timeline...")
    timeline = analyze_attack_timeline(all_auth_attempts, packet_times)
    
    # Generate CTF answers
    console.print("[+] 🎯 Generating CTF question answers...")
    ctf_answers = generate_ctf_answers(pcap, all_auth_attempts, port_scans,
                                      packet_stats, cve_findings, flags_found, timeline)

    # Export transferred files
    if do_exports and not quick:
        console.print("[+] Exporting transferred files...")
        for proto in ("http", "smb", "tftp", "imf"):
            tshark_export_objects(pcap, proto, paths["files"]/proto)

    # File Carving
    carved_files = []
    if do_carve and not quick:
        carved_files = carve_files_from_pcap(pcap, paths["hidden"])

    # Generate enhanced reports
    console.print("[+] Creating comprehensive reports...")

    # Authentication attempts report
    auth_attempt_rows = []
    for attempt in all_auth_attempts:
        auth_attempt_rows.append({
            "protocol": attempt.proto,
            "email": attempt.email,
            "username": attempt.username,
            "password": attempt.password,
            "success": "YES" if attempt.success else "NO",
            "request_frame": attempt.frame_request,
            "response_frame": attempt.frame_response,
            "tcp_stream": attempt.tcp_stream,
            "src_ip": attempt.src_ip,
            "dst_ip": attempt.dst_ip,
            "context": attempt.context
        })

    auth_headers = ["protocol", "email", "username", "password", "success", "request_frame", "response_frame", "tcp_stream", "src_ip", "dst_ip", "context"]
    write_csv(paths["creds"]/"authentication_attempts.csv", auth_attempt_rows, auth_headers)

    # Successful authentications only
    successful_attempts = [row for row in auth_attempt_rows if row["success"] == "YES"]
    write_csv(paths["creds"]/"successful_authentications.csv", successful_attempts, auth_headers)

    # Port scans
    if port_scans:
        scan_headers = ["scanner", "target", "ports", "port_count", "scan_type"]
        write_csv(paths["anom"]/"port_scans.csv", port_scans, scan_headers)

    # CVE findings
    if cve_findings:
        cve_headers = ["cve_id", "name", "description", "frame", "src_ip", "dst_ip", "evidence", "context"]
        write_csv(paths["anom"]/"cve_detections.csv", cve_findings, cve_headers)

    # Carved files
    if carved_files:
        carved_headers = ["filename", "type", "size", "source_stream", "start_offset", "end_offset"]
        write_csv(paths["hidden"]/"carved_files.csv", carved_files, carved_headers)

    # Timeline
    if timeline:
        timeline_headers = ["timestamp", "frame", "event_type", "protocol", "src_ip", "dst_ip", "success", "details", "context"]
        write_csv(paths["anom"]/"attack_timeline.csv", timeline, timeline_headers)

    # Flags found
    if flags_found:
        flag_headers = ["flag", "source", "frame", "context"]
        write_csv(paths["flags"]/"flags_detected.csv", flags_found, flag_headers)

    # CTF Answers - The Money Shot!
    console.print("[+] 💰 Generating instant CTF answers...")

    # Write CTF answers in multiple formats
    ctf_answer_rows = []
    for answer in ctf_answers:
        ctf_answer_rows.append({
            "question": answer.question,
            "answer": answer.answer,
            "confidence": answer.confidence,
            "frame_reference": answer.frame_reference,
            "context": answer.context
        })

    ctf_headers = ["question", "answer", "confidence", "frame_reference", "context"]
    write_csv(paths["answers"]/"ctf_answers.csv", ctf_answer_rows, ctf_headers)

    # Human-readable CTF quick answers
    ctf_quick_answers = f"""
🏆 CTF QUICK ANSWERS - {pcap.name}
{'='*50}

INSTANT WINS:
"""

    high_confidence_answers = [a for a in ctf_answers if a.confidence == "HIGH"]
    for answer in high_confidence_answers:
        ctf_quick_answers += f"✅ {answer.question}\n   → {answer.answer}\n   📍 Frame: {answer.frame_reference}\n\n"

    if successful_attempts:
        ctf_quick_answers += f"WORKING CREDENTIALS:\n"
        for attempt in successful_attempts[:5]:
            ctf_quick_answers += f"✅ {attempt['username']}:{attempt['password']} (Frame {attempt['request_frame']}) [{attempt['protocol']}]\n"
        ctf_quick_answers += "\n"

    if flags_found:
        ctf_quick_answers += f"FLAGS DISCOVERED:\n"
        for flag in flags_found:
            ctf_quick_answers += f"🏁 {flag['flag']} (Frame {flag['frame']}) [{flag['source']}]\n"
        ctf_quick_answers += "\n"

    if carved_files:
        ctf_quick_answers += f"HIDDEN FILES DISCOVERED:\n"
        for f in carved_files[:5]:
            ctf_quick_answers += f"📦 {f['filename']} ({f['size'] // 1024} KB) [{f['type']}]\n"
        ctf_quick_answers += "\n"

    if cve_findings:
        ctf_quick_answers += f"VULNERABILITIES DETECTED:\n"
        for cve in cve_findings[:3]:
            ctf_quick_answers += f"🚨 {cve['cve_id']} - {cve['name']} (Frame {cve['frame']})\n"
        ctf_quick_answers += "\n"

    ctf_quick_answers += f"""
INVESTIGATION LEADS:
- Total authentication attempts: {len(all_auth_attempts)}
- Successful logins: {len(successful_attempts)}
- Port scans detected: {len(port_scans)}
- CVE patterns found: {len(cve_findings)}
- Hidden files carved: {len(carved_files)}

NEXT STEPS:
1. Check successful_authentications.csv for working credentials
2. Use frame numbers to jump to exact packets in Wireshark
3. Follow TCP streams for full conversations
4. Check extracted files in 40_files/ and 41_hidden/

🎯 All detailed results in: {outdir}
"""

    (paths["answers"]/"ctf_quick_answers.txt").write_text(ctf_quick_answers, encoding="utf-8")

    # Summary statistics
    summary = {
        "analysis_timestamp": start,
        "pcap_file": str(pcap),
        "total_packets": len(idx),
        "unique_ips": len(packet_stats),
        "authentication_attempts": len(all_auth_attempts),
        "successful_authentications": len(successful_attempts),
        "port_scans_detected": len(port_scans),
        "cve_patterns_found": len(cve_findings),
        "flags_discovered": len(flags_found),
        "carved_files_found": len(carved_files),
        "ctf_answers_generated": len(ctf_answers),
        "high_confidence_answers": len(high_confidence_answers)
    }
    write_json(paths["answers"]/"analysis_summary.json", summary)

    # Create master README
    readme_content = f"""
🚀 CTF pcapxploit Analysis Results
===============================

Analysis completed: {start}
PCAP file: {pcap.name}

🎯 INSTANT CTF WINS:
- Authentication attempts: {len(all_auth_attempts)}
- Successful logins: {len(successful_attempts)}
- Flags found: {len(flags_found)}
- CVE patterns: {len(cve_findings)}
- Port scans: {len(port_scans)}
- Carved files: {len(carved_files)}

📁 KEY FILES TO CHECK:
⭐ 80_answers/ctf_quick_answers.txt     - INSTANT ANSWERS!
⭐ 30_creds/successful_authentications.csv - Working credentials
⭐ 90_flags/flags_detected.csv         - Found flags
⭐ 41_hidden/carved_files.csv          - Hidden files extracted from raw data
⭐ 70_anomalies/cve_detections.csv     - Vulnerabilities
⭐ 70_anomalies/port_scans.csv         - Scanning activity

🔍 INVESTIGATION WORKFLOW:
1. Read ctf_quick_answers.txt for instant wins
2. Check successful_authentications.csv for working logins
3. Use frame numbers to jump to packets in Wireshark
4. Follow TCP streams for complete conversations
5. Examine extracted files in 40_files/ and 41_hidden/

🏆 CTF SUCCESS TIPS:
- Look for HIGH confidence answers first
- Working credentials often contain flags or hints
- Check CVE patterns for exploit details
- Port scan data reveals attack methodology
"""

    (outdir/"README.txt").write_text(readme_content, encoding="utf-8")

    console.print(f"[+] 🎉 CTF Analysis Complete!")
    console.print(f"[+] 💰 Found {len(successful_attempts)} working credentials")
    console.print(f"[+] 🏁 Discovered {len(flags_found)} flags")
    console.print(f"[+] 🥩 Carved {len(carved_files)} hidden files")
    console.print(f"[+] 🎯 Generated {len(high_confidence_answers)} high-confidence CTF answers")
    console.print(f"[+] 📍 Results: {outdir}")
    console.print(f"[+] 🚀 Quick wins: {outdir}/80_answers/ctf_quick_answers.txt")

    return outdir

# ------------------------
# CLI
# ------------------------

def parse_args():
    p = argparse.ArgumentParser(description="PCAP triage helper for CTF network forensics challenges")
    p.add_argument("pcap", help="Path to .pcap/.pcapng file")
    p.add_argument("flag", nargs="?", help="Flag prefix (auto) or full regex in quotes", default=None)
    p.add_argument("-o","--outdir", default="pcapxp_out", help="Output directory")
    p.add_argument("--no-export-objects", action="store_true", help="Skip TShark object export")
    p.add_argument("--quick", action="store_true", help="Skip file export and carving")
    p.add_argument("--carve-files", action="store_true", help="Enable experimental file carving from raw data")
    return p.parse_args()

if __name__ == "__main__":
    args = parse_args()
    pcap = Path(args.pcap)
    if not pcap.exists():
        console.print(f"[!] PCAP not found: {pcap}")
        sys.exit(1)
    outdir = Path(args.outdir)
    mkdirp(outdir)
    if not have_tshark():
        console.print("[!] TShark not found in PATH. Only --carve-files can produce results without it.")

    console.print("🚀 PcapXploit - CTF PCAP triage")
    console.print("=" * 50)

    flag_pat = build_flag_regex(args.flag) if args.flag else None
    analyze(pcap, outdir, flag_pat, do_exports=(not args.no_export_objects), do_carve=args.carve_files, quick=args.quick)
