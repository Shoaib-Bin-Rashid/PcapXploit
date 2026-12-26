"""End-to-end: run the CLI on captures built in conftest.py and read the reports it writes."""
import json

import pytest

from conftest import CLIENT, NOTE, PNG, SCAN_PORTS, SERVER, needs_tshark, rows, run_tool

pytestmark = needs_tshark


def logins(report):
    return {(r["protocol"], r["username"], r["password"], r["success"])
            for r in rows(report / "30_creds" / "authentication_attempts.csv")}


# --- cleartext credentials -------------------------------------------------

def test_http_form_login_failed_and_successful(attack_report):
    assert ("http-post", "admin", "wrong1", "NO") in logins(attack_report)
    assert ("http-post", "admin", "S3cret", "YES") in logins(attack_report)


def test_http_json_login(attack_report):
    assert ("http-post", "bob", "jsonpw", "YES") in logins(attack_report)


def test_http_basic_auth(attack_report):
    assert ("http-basic", "root", "toor", "YES") in logins(attack_report)


def test_ftp_login_successful_and_failed(attack_report):
    assert ("ftp", "ftpuser", "ftppass", "YES") in logins(attack_report)
    assert ("ftp", "guest", "nope", "NO") in logins(attack_report)


def test_smtp_auth_plain(attack_report):
    assert ("smtp", "u@example.com", "mailpass", "YES") in logins(attack_report)


def test_no_unexpected_logins(attack_report):
    assert len(logins(attack_report)) == 7


def test_successful_authentications_lists_only_successes(attack_report):
    ok = rows(attack_report / "30_creds" / "successful_authentications.csv")
    assert {r["success"] for r in ok} == {"YES"}
    assert {r["password"] for r in ok} == {"S3cret", "jsonpw", "toor", "ftppass", "mailpass"}


def test_login_rows_carry_addresses_and_frames(attack_report):
    for r in rows(attack_report / "30_creds" / "authentication_attempts.csv"):
        assert (r["src_ip"], r["dst_ip"]) == (CLIENT, SERVER)
        assert r["request_frame"] and r["response_frame"]


# --- DNS, HTTP objects, flags ---------------------------------------------

def test_dns_names_and_answers(attack_report):
    dns = rows(attack_report / "10_dns" / "dns_queries.csv")
    assert {r["dns.qry.name"] for r in dns} == {"files.example.test"}
    assert "198.51.100.7" in {r["dns.a"] for r in dns}


def test_http_requests_are_listed(attack_report):
    uris = {r["http.request.uri"] for r in rows(attack_report / "20_http" / "http_requests.csv")}
    assert {"/login", "/note.txt", "/cgi-bin/status"} <= uris


def test_http_object_is_exported_byte_for_byte(attack_report):
    assert (attack_report / "40_files" / "http" / "note.txt").read_bytes() == NOTE


def test_flags_in_uri_raw_payload_and_http_body(attack_report):
    found = {(r["flag"], r["source"]) for r in rows(attack_report / "90_flags" / "flags_detected.csv")}
    assert found == {("flag{in_uri}", "http-uri"), ("flag{in_payload}", "payload"), ("flag{in_body}", "payload")}


def test_flag_argument_accepts_a_regex(attack_pcap, tmp_path):
    out = tmp_path / "out"
    assert run_tool(attack_pcap, out, "--quick", flag=r"flag\{in_p[a-z]+\}").returncode == 0
    assert {r["flag"] for r in rows(out / "90_flags" / "flags_detected.csv")} == {"flag{in_payload}"}


def test_no_flag_argument_means_no_flag_report(attack_pcap, tmp_path):
    out = tmp_path / "out"
    assert run_tool(attack_pcap, out, "--quick", flag=None).returncode == 0
    assert not (out / "90_flags" / "flags_detected.csv").exists()


# --- signatures, scans, carving, summary -----------------------------------

def test_exploit_signatures(attack_report):
    found = {(r["cve_id"], r["src_ip"]) for r in rows(attack_report / "70_anomalies" / "cve_detections.csv")}
    assert found == {("CVE-2021-44228", CLIENT), ("CVE-2014-6271", CLIENT)}


def test_port_scan_names_the_prober_not_the_target(attack_report):
    scans = rows(attack_report / "70_anomalies" / "port_scans.csv")
    assert [(r["scanner"], r["target"]) for r in scans] == [(CLIENT, SERVER)]
    assert {str(p) for p in SCAN_PORTS} <= set(scans[0]["ports"].split(","))


def test_file_split_across_segments_is_carved(attack_report):
    assert [p.read_bytes() for p in (attack_report / "41_hidden").glob("*.png")] == [PNG]
    assert [r["type"] for r in rows(attack_report / "41_hidden" / "carved_files.csv")] == ["png"]


def test_timeline_has_real_timestamps(attack_report):
    timeline = rows(attack_report / "70_anomalies" / "attack_timeline.csv")
    assert len(timeline) == 7
    assert all(float(r["timestamp"]) > 0 for r in timeline)


def test_answers_and_summary(attack_report):
    answers = {r["question"]: r["answer"] for r in rows(attack_report / "80_answers" / "ctf_answers.csv")}
    assert answers["What is the attacker's IP address?"] == CLIENT
    assert answers["What is the victim's IP address?"] == SERVER
    assert answers["How many failed login attempts were made?"] == "2"
    summary = json.loads((attack_report / "80_answers" / "analysis_summary.json").read_text())
    assert summary["authentication_attempts"] == 7
    assert summary["successful_authentications"] == 5
    assert summary["flags_discovered"] == 3
    assert summary["carved_files_found"] == 1
    assert "flag{in_payload}" in (attack_report / "80_answers" / "ctf_quick_answers.txt").read_text(encoding="utf-8")


def test_quick_skips_export_and_carving(attack_pcap, tmp_path):
    out = tmp_path / "out"
    assert run_tool(attack_pcap, out, "--carve-files", "--quick").returncode == 0
    assert not list((out / "41_hidden").iterdir())
    assert not list((out / "40_files").iterdir())


def test_no_export_objects_flag(attack_pcap, tmp_path):
    out = tmp_path / "out"
    assert run_tool(attack_pcap, out, "--no-export-objects").returncode == 0
    assert not list((out / "40_files").iterdir())


# --- negative cases --------------------------------------------------------

def test_benign_capture_reports_nothing(benign_report):
    assert rows(benign_report / "30_creds" / "authentication_attempts.csv") == []
    assert rows(benign_report / "30_creds" / "successful_authentications.csv") == []
    for name in ("90_flags/flags_detected.csv", "70_anomalies/cve_detections.csv",
                 "70_anomalies/port_scans.csv", "70_anomalies/attack_timeline.csv",
                 "41_hidden/carved_files.csv"):
        assert not (benign_report / name).exists(), name
    summary = json.loads((benign_report / "80_answers" / "analysis_summary.json").read_text())
    assert summary["total_packets"] == 62
    for key in ("authentication_attempts", "successful_authentications", "port_scans_detected",
                "cve_patterns_found", "flags_discovered", "carved_files_found"):
        assert summary[key] == 0, key


def test_benign_capture_names_no_attacker(benign_report):
    questions = {r["question"] for r in rows(benign_report / "80_answers" / "ctf_answers.csv")}
    assert "What is the attacker's IP address?" not in questions


def test_benign_capture_still_lists_dns_and_http(benign_report):
    assert {r["dns.qry.name"] for r in rows(benign_report / "10_dns" / "dns_queries.csv")} == {"www.example.test"}
    assert len(rows(benign_report / "20_http" / "http_requests.csv")) == 12


def test_missing_capture_exits_with_error(tmp_path):
    result = run_tool(tmp_path / "absent.pcap", tmp_path / "out")
    assert result.returncode == 1
    assert "PCAP not found" in result.stdout


def test_file_that_is_not_a_capture_exits_with_error(tmp_path):
    bogus = tmp_path / "bogus.pcap"
    bogus.write_bytes(b"this is not a capture file\n" * 4)
    result = run_tool(bogus, tmp_path / "out")
    assert result.returncode == 1
    assert "could not read any packet" in result.stdout
