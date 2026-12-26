"""Pure functions, no tshark needed."""
import base64

import pytest

import pcapxploit as px


def test_flag_prefix_becomes_brace_pattern():
    pat = px.build_flag_regex("CTF")
    assert pat.findall("x CTF{abc} flag{no} CTF{d_e}") == ["CTF{abc}", "CTF{d_e}"]


def test_flag_full_regex_is_used_as_is():
    assert px.build_flag_regex(r"picoCTF\{\w+\}").findall("picoCTF{ok} picoCTF{}") == ["picoCTF{ok}"]


def test_invalid_flag_regex_is_ignored():
    assert px.build_flag_regex("flag{[") is None
    assert px.build_flag_regex(None) is None


@pytest.mark.parametrize("line,expected", [
    ('"1","a,b","c"', ["1", "a,b", "c"]),
    ('"say ""hi""",,x', ['say "hi"', "", "x"]),
    ("", [""]),
])
def test_parse_csv_line(line, expected):
    assert px.parse_csv_line(line) == expected


def test_ascii_strings_drops_short_and_binary_runs():
    assert px.ascii_strings(b"\x00abcd\x01xy\x02hello world\xff") == ["abcd", "hello world"]


def test_b64_decode_respects_minimum_length():
    token = base64.b64encode(b"root:toor").decode()
    assert px.try_b64_decode(token, min_len=4) == b"root:toor"
    assert px.try_b64_decode("QQ==") is None


@pytest.mark.parametrize("ip,private", [
    ("10.1.2.3", True), ("192.168.0.1", True), ("172.16.0.1", True), ("172.31.255.1", True),
    ("172.32.0.1", False), ("8.8.8.8", False), ("", False),
])
def test_is_private_ip(ip, private):
    assert px.is_private_ip(ip) is private


def test_username_from_form_and_json():
    assert px.extract_username_from_http_post("user=alice&password=x") == "alice"
    assert px.extract_username_from_http_post('{"login": "bob", "password": "x"}') == "bob"
    assert px.extract_username_from_http_post("color=red") == ""
    assert px.extract_username_from_http_post("{broken json") == ""


def test_passwords_from_nested_json():
    found = px.extract_passwords_from_json({"user": {"name": "a", "password": "p1"}, "items": [{"api_key": "k1"}]}, "5", "0")
    assert {(r.field_name, r.password, r.context) for r in found} == {
        ("password", "p1", "user.password=p1"), ("api_key", "k1", "items[0].api_key=k1")}


def test_form_without_password_field_yields_nothing():
    assert px.extract_passwords_from_http_post("q=search+terms&page=2", "1", "0") == []


def test_emails_from_text_are_lowercased():
    found = px.extract_emails_from_text("MAIL FROM:<Alice@Example.COM> size=1", "smtp", "3", "1")
    assert [r.email for r in found] == ["alice@example.com"]
    assert px.extract_emails_from_text("no address here", "smtp", "3", "1") == []


def packet(src, sport, dst, dport):
    return {"ip.src": src, "ip.dst": dst, "tcp.srcport": str(sport), "tcp.dstport": str(dport)}


def test_port_scan_needs_ten_distinct_ports():
    probes = [packet("a", 40000 + i, "b", 100 + i) for i in range(9)]
    assert px.detect_port_scans(probes) == []
    probes.append(packet("a", 40009, "b", 109))
    assert [(s["scanner"], s["target"], s["port_count"]) for s in px.detect_port_scans(probes)] == [("a", "b", 10)]


def test_replies_to_many_client_ports_are_not_a_scan():
    traffic = []
    for i in range(20):
        traffic.append(packet("client", 50000 + i, "server", 80))
        traffic.append(packet("server", 80, "client", 50000 + i))
    assert px.detect_port_scans(traffic) == []


@pytest.mark.parametrize("text,cve", [
    ("${jndi:ldap://x/a}", "CVE-2021-44228"),
    ("() { :; }; /bin/id", "CVE-2014-6271"),
    ("%{(#_='multipart/form-data')}", "CVE-2017-5638"),
])
def test_signature_matches(text, cve):
    row = {"http.request.uri": "/", "http.user_agent": text, "frame.number": "9", "ip.src": "s", "ip.dst": "d"}
    assert {f["cve_id"] for f in px.detect_cves([], [row], [])} == {cve}
    assert {f["cve_id"] for f in px.detect_cves([text], [], ["4"])} == {cve}


def test_ordinary_requests_match_no_signature():
    row = {"http.request.uri": "/bin/sh?x=%7Bheartbeat%7D", "http.user_agent": "Mozilla/5.0 (X11; Linux)"}
    assert px.detect_cves(["#!/bin/sh\necho heartbeat ${HOME}"], [row], ["1"]) == []


def test_attacker_needs_suspicious_activity():
    quiet = {"192.168.1.5": 100, "8.8.8.8": 100}
    assert px.identify_attacker_victim(quiet, [], [], [])[0] == ""
    scan = [{"scanner": "8.8.8.8", "target": "192.168.1.5"}]
    assert px.identify_attacker_victim(quiet, [], scan, []) == ("8.8.8.8", "192.168.1.5")
