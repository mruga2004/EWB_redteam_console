# EWB Red Team Triage Console

A Flask + vanilla HTML/JS console for **authorized** passive reconnaissance, private-lab host discovery, selective or full Nmap/NSE triage, false-negative flagging, and ZIP evidence export.

> **Authorization & Safety Notice:** Private RFC1918 networks are enforced by default. Use only on lab targets or explicitly authorized assets. This console performs reconnaissance and non-exploitation triage only.

---

## Table of Contents

1. [Overview & Theory](#overview--theory)
2. [Architecture & Triage Logic](#architecture--triage-logic)
3. [Techniques & Tooling](#techniques--tooling)
4. [Clone](#clone)
5. [Requirements Check & Setup](#requirements-check--setup)
6. [Run](#run)
7. [User Manual](#user-manual)
8. [Output Artifacts & `summary.json`](#output-artifacts--summaryjson)
9. [Dry-Runs vs. Final Submission Evidence](#dry-runs-vs-final-submission-evidence)
10. [Troubleshooting](#troubleshooting)

---

## Overview & Theory

Security triage separates **observation** from **exploitation**:

- **Passive reconnaissance** gathers publicly exposed registration, certificate transparency, and DNS records without sending packets to target infrastructure.
- **Host discovery & port scanning** map reachability and open attack surface. Default top-1,000 TCP scans are fast, but legacy or backdoor services frequently listen on high or non-default ports—requiring full `-p-` sweeps for completeness.
- **Service/version fingerprinting & NSE scripts** infer software banners and check known misconfigurations, while respecting **false negatives**: automated vulnerability scripts can stay silent even when a vulnerable version is present (for example, Samba `3.0.20` / `CVE-2007-2447`).

---

## Architecture & Triage Logic

- **Backend (`app.py`):** Flask API (`/api/passive`, `/api/lab`, `/api/job/<id>`, `/api/export-zip`) running background worker threads with `threading.Lock`-protected job logs, RFC1918 CIDR/IP guards, and `subprocess.run` timeouts.
- **Frontend (`index.html`):** Single-page console with `crt.sh` launch link, **Scan all** toggle that disables **Challenge Ports** when active, live log polling, KPI summary cards, and ZIP export.
- **Selective vs. Full Lab Mode (`scan_all`):**
  - `scan_all = true` (default): Runs `hosts.txt` (`nmap -sn`), ICMP reachability check (`ping -c 4`), `quick.txt`, `allports.txt` (`-sS -p-`), `ver.txt` (`-sV -O`), `scripts.txt` (`-sC -sV`), FTP/SMB NSE checks, optional `whatweb` / `nikto` (capped at `180s`), optional allowlisted challenge ports (`challenge.txt`), and writes `summary.json`.
  - `scan_all = false`: Skips the full suite and runs targeted `-sV` triage on up to 3 allowlisted challenge ports (`23, 1524, 2049, 3306, 5900, 6667`), plus `showmount -e` when `2049` is selected.
- **RDAP Fallback:** If port 43 `whois` fails, times out, or is unreachable, `app.py` automatically queries HTTPS RDAP endpoints (`rdap.verisign.com` for `.com` and `rdap.org` fallback).
- **Non-Interactive `sudo -n`:** Privileged flags (`-sn`, `-sS`, `-O`, `smb-vuln*`) invoke `sudo -n nmap` so background jobs never hang waiting on a terminal prompt.

---

## Techniques & Tooling

| Phase / Layer | Technique | Tool / Mechanism | Artifact |
| :--- | :--- | :--- | :--- |
| Passive | WHOIS + HTTPS RDAP fallback | `whois`, `urllib` RDAP | `whois.txt` |
| Passive | DNS enumeration | `dig` (`A`, `MX`, `NS`, `TXT`), `nslookup` | `dns_recon.txt` |
| Passive | Certificate Transparency | Browser link to `crt.sh` | Manual / browser |
| Discovery | Subnet sweep & ICMP check | `sudo -n nmap -sn`, `ping -c 4` | `hosts.txt`, console |
| Active | Top-1000 & full TCP sweep | `nmap`, `sudo -n nmap -sS -p-` | `quick.txt`, `allports.txt` |
| Active | Service/OS & default scripts | `sudo -n nmap -sV -O`, `nmap -sC -sV` | `ver.txt`, `scripts.txt` |
| Triage | FTP & SMB checks | `ftp-anon`, `ftp-vsftpd-backdoor`, `smb-os-discovery`, `smb-vuln*` | `ftp_*.txt`, `smb_*.txt` |
| Triage | Web & NFS checks | `whatweb`, `nikto` (`-maxtime 180s`), `showmount -e` | `whatweb.txt`, `nikto.txt`, `nfs_exports.txt` |
| Triage | Challenge-port check | `nmap -sV -p <ports>` | `challenge.txt` |

---

## Clone

```bash
