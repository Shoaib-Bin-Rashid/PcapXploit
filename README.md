# PcapXploit

[![tests](https://github.com/Shoaib-Bin-Rashid/PcapXploit/actions/workflows/tests.yml/badge.svg)](https://github.com/Shoaib-Bin-Rashid/PcapXploit/actions/workflows/tests.yml)

A single-file Python script that runs `tshark` over a `.pcap` / `.pcapng` file and writes
the things a CTF network-forensics challenge usually asks about into CSV reports:
cleartext logins, DNS names, HTTP requests and transferred objects, flag-shaped strings,
a few exploit signatures and port scans.

It is a triage helper. Every row carries a frame number so the finding can be confirmed
in Wireshark; nothing it prints should be trusted without that check.

## What it does

| Report | Content | How it is found |
|---|---|---|
| `30_creds/authentication_attempts.csv` | HTTP Basic, HTTP POST form / JSON logins, FTP `USER`/`PASS`, SMTP `AUTH PLAIN`, each marked `YES`/`NO` | tshark fields; success is the next HTTP status in the stream (200/301/302), FTP 230, SMTP 235 |
| `30_creds/successful_authentications.csv` | The `YES` rows only | |
| `10_dns/dns_queries.csv` | Queried names and first A record per DNS packet | `dns.qry.name`, `dns.a` |
| `20_http/http_requests.csv`, `http_responses.csv` | Method, host, URI, user agent, status code | tshark fields |
| `40_files/<proto>/` | Objects transferred over HTTP, SMB, TFTP, IMF | `tshark --export-objects` |
| `90_flags/flags_detected.csv` | Matches of the flag pattern in HTTP URIs and in every TCP/UDP payload | regex on printable strings of each packet |
| `70_anomalies/cve_detections.csv` | Shellshock (CVE-2014-6271), Log4Shell (CVE-2021-44228), Struts OGNL (CVE-2017-5638) request strings | regex on URI, User-Agent and undecoded payloads |
| `70_anomalies/port_scans.csv` | A source that probes 10 or more distinct ports on one host | packet index, replies ignored |
| `70_anomalies/attack_timeline.csv` | The login attempts in time order | |
| `41_hidden/` (with `--carve-files`) | PNG, JPEG (JFIF), ZIP and PDF files cut out of TCP/UDP payloads | scapy, magic bytes |
| `80_answers/` | `ctf_answers.csv`, `ctf_quick_answers.txt`, `analysis_summary.json`: a summary of the above plus a guessed attacker and victim address | heuristics, see Limits |
| `00_meta/packets_index.csv` | One row per packet: time, length, protocols, addresses, ports, stream | |

## Requirements

- Python 3 (CI runs 3.12)
- `tshark` (the Wireshark command line tool) on `PATH`. Without it only `--carve-files` produces output.
- Optional Python packages: `scapy` (needed for `--carve-files`), `rich` (coloured console output)

## Install

```bash
git clone https://github.com/Shoaib-Bin-Rashid/PcapXploit.git
cd PcapXploit
pip install -r requirements.txt

# tshark
sudo apt-get install tshark      # Debian / Ubuntu
brew install wireshark           # macOS
```

## Usage

```bash
# look for flag{...}; a bare word is treated as a prefix
python3 pcapxploit.py challenge.pcap flag

# a full regular expression
python3 pcapxploit.py challenge.pcap 'CTF\{[^}]+\}'

# also carve files out of raw payloads
python3 pcapxploit.py challenge.pcap flag --carve-files

# skip object export and carving
python3 pcapxploit.py challenge.pcap flag --quick

# choose the output directory (default: pcapxp_out)
python3 pcapxploit.py challenge.pcap flag -o results
```

Other options: `--no-export-objects`. Without a flag argument no flag search is done.
The script exits with status 1 if the capture is missing or tshark cannot read a packet from it.

Then start with `pcapxp_out/80_answers/ctf_quick_answers.txt`.

## Tests

The suite is offline. `tests/conftest.py` builds two small captures with scapy at test time
(one with an example of every finding above, one with ordinary browsing), runs the script on
them as a subprocess and checks the reports. No capture file is stored in the repository and
no network access is needed.

```bash
pip install -r requirements-dev.txt
python -m pytest
```

What is covered:

- `tests/test_cli.py` (end to end, needs tshark): HTTP form, JSON and Basic logins, FTP and SMTP
  logins with success and failure, DNS names and answers, HTTP object export byte for byte,
  flags in a URI, a raw payload and an HTTP response body, custom flag regex, the three
  signatures, port scan attribution, carving a PNG split across two TCP segments, the timeline,
  the summary files, `--quick` and `--no-export-objects`. Negative cases: a benign capture
  yields no logins, flags, signatures, scans, carved files or attacker; a missing file and a
  file that is not a capture exit with status 1.
- `tests/test_units.py` (no tshark): flag pattern building, CSV line parsing, string extraction,
  base64 handling, private-address check, form / JSON credential parsing, port scan counting,
  signature matching and non-matching, attacker selection.

The end-to-end tests are skipped when `tshark` is not installed. CI installs it and runs
everything on each push and pull request.

## Limits

- Cleartext only. Nothing inside TLS, SSH or any other encrypted session is seen.
- Protocols are recognised by tshark, mostly by port: FTP on 21, SMTP on 25, HTTP on the usual
  ports. Logins on non-standard ports are missed. Telnet, POP3, IMAP, SMB and Kerberos logins
  are not parsed. SMTP `AUTH LOGIN` (multi-step) is not parsed, only `AUTH PLAIN` in one line.
- "Success" for an HTTP login means the next response had status 200, 301 or 302. A site that
  answers 200 with an error page is reported as a success.
- One FTP and one SMTP login is kept per TCP stream (the last one).
- Password fields in forms and JSON are matched by substring (`pass`, `key`, `token`, `auth`, ...),
  so unrelated fields such as `keyword` are reported too.
- Flags are matched per packet on printable text. A flag split across packets, compressed,
  base64- or hex-encoded, or hidden in an exported file is not found.
- The signature list has three entries and matches request strings only. It does not confirm
  that an exploit worked, and it knows nothing about binary exploits.
- The attacker / victim answer is a score built from failed logins, port scans and private
  address ranges, and needs more than 10 packets per address. It can be wrong and is absent
  when nothing suspicious is seen.
- Port scan detection needs 10 distinct destination ports from one source to one host.
  Slow or distributed scans are not recognised.
- Carving loads the whole capture into memory with scapy, does not handle out-of-order
  overlaps or missing segments, finds JPEG only with a JFIF header, cuts JPEG at the first
  `FFD9`, and assumes ZIP archives have no trailing comment.
- All packets are indexed through repeated tshark passes, so large captures are slow.
- Tested with tshark 4.2 and 4.6 on Linux and macOS. Field names differ in old tshark releases.

## Intended use

Analysis of capture files from CTF challenges, labs and traffic you are authorised to inspect.
The script only reads capture files; it does not sniff, send or replay traffic.

## License

MIT, see [LICENSE](LICENSE). Author: Shoaib Bin Rashid.
