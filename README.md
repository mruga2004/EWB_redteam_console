# EWB Red Team Triage Console

A Flask-based security reconnaissance and triage console for **authorized security testing**, private-lab host discovery, selective or full Nmap/NSE scanning, false-negative identification, and ZIP evidence export.

> **Authorization & Safety Notice:** Private RFC1918 networks are enforced by default. Use this console only against systems you own, private lab environments, or explicitly authorized targets. This tool performs reconnaissance and non-exploitation security triage.

---

## Table of Contents

1. [Overview](#overview)
2. [Architecture](#architecture)
3. [Techniques & Tooling](#techniques--tooling)
4. [Clone the Repository](#clone-the-repository)
5. [Requirements Check & Setup](#requirements-check--setup)
6. [Run the Application](#run-the-application)
7. [User Manual](#user-manual)
8. [Output Artifacts](#output-artifacts)
9. [False-Negative Analysis](#false-negative-analysis)
10. [Dry Runs & Final Evidence](#dry-runs--final-evidence)
11. [Troubleshooting](#troubleshooting)
12. [Security Considerations](#security-considerations)

---

## 1. Overview

Security triage separates observation and vulnerability assessment from exploitation.

The EWB Red Team Triage Console combines passive reconnaissance, network discovery, service enumeration, and automated security checks into one web interface.

### Core Capabilities

- WHOIS lookups with HTTPS RDAP fallback.
- DNS reconnaissance using `dig` and `nslookup`.
- Certificate Transparency research through crt.sh.
- Private-lab subnet host discovery.
- TCP port scanning using Nmap.
- Top-1,000 and full TCP port scans.
- Service and operating-system fingerprinting.
- Nmap NSE-based security checks.
- FTP, SMB, HTTP, and NFS triage.
- Selective challenge-port scanning.
- False-negative identification.
- Live job logs and scan progress.
- JSON summaries and ZIP evidence exports.

### Why Full Port Scanning Matters

Default Nmap scans commonly inspect the top 1,000 TCP ports. However, services may operate on unusual or high-numbered ports.

Full TCP port enumeration using `-p-` can reveal additional exposed services that a default scan might miss.

Automated vulnerability scripts can also produce false negatives. A silent NSE result does not necessarily establish that a service is secure.

---

## 2. Architecture

### Backend — `app.py`

The Flask backend provides:

- `/api/passive` — Passive reconnaissance.
- `/api/lab` — Authorized private-lab scanning.
- `/api/job/<id>` — Job status and live logs.
- `/api/export-zip` — Evidence ZIP export.

Additional backend features:

- Background worker threads.
- Thread-safe job logging using `threading.Lock`.
- RFC1918 CIDR and IP validation.
- Subprocess execution with timeouts.
- RDAP fallback for WHOIS failures.
- Non-interactive privileged Nmap execution through `sudo -n`.

### Frontend — `index.html`

The frontend provides a single-page security dashboard with:

- Passive reconnaissance controls.
- Lab network and target configuration.
- Scan All toggle.
- Selective Challenge Ports mode.
- Live log polling.
- KPI summary cards.
- Evidence ZIP export.

### Scan Modes

**Full Lab Mode (`scan_all = true`)**

Runs the complete reconnaissance and triage workflow:

1. Host discovery using `nmap -sn`.
2. ICMP reachability checks.
3. Quick TCP port scanning.
4. Full TCP port enumeration.
5. Service and OS fingerprinting.
6. Default NSE script checks.
7. FTP and SMB security checks.
8. Optional WhatWeb and Nikto analysis.
9. Optional authorized challenge-port checks.
10. JSON summary generation.

**Selective Lab Mode (`scan_all = false`)**

Runs targeted service/version checks against up to three allowlisted challenge ports.

Supported challenge ports:

| Port | Service |
|---|---|
| 23 | Telnet |
| 1524 | Common lab backdoor port |
| 2049 | NFS |
| 3306 | MySQL |
| 5900 | VNC |
| 6667 | IRC |

When port 2049 is selected, the application can additionally run `showmount -e`.

---

## 3. Techniques & Tooling

| Phase | Technique | Tool | Output |
|---|---|---|---|
| Passive | WHOIS lookup | whois | whois.txt |
| Passive | RDAP fallback | HTTPS / urllib | whois.txt |
| Passive | DNS enumeration | dig / nslookup | dns_recon.txt |
| Passive | Certificate Transparency | crt.sh | Browser research |
| Discovery | Host discovery | Nmap | hosts.txt |
| Discovery | ICMP checks | ping | Console logs |
| Active | Top-1,000 TCP scan | Nmap | quick.txt |
| Active | Full TCP scan | Nmap | allports.txt |
| Enumeration | Service detection | Nmap | ver.txt |
| Enumeration | Default NSE scripts | Nmap | scripts.txt |
| Triage | FTP checks | Nmap NSE | ftp_*.txt |
| Triage | SMB checks | Nmap NSE | smb_*.txt |
| Triage | Web fingerprinting | WhatWeb | whatweb.txt |
| Triage | Web security checks | Nikto | nikto.txt |
| Triage | NFS enumeration | showmount | nfs_exports.txt |
| Selective | Challenge-port checks | Nmap | challenge.txt |

---

## 4. Clone the Repository

Clone the project repository:

```bash
git clone https://github.com/mruga2004/EWB_redteam_console.git
cd EWB_redteam_console
```

Confirm the project files:

```bash
ls -la
```

Expected important files:

```text
.
├── app.py
├── index.html
├── requirements.txt
└── README.md
```

Your actual project structure may contain additional files and directories.

---

## 5. Requirements Check & Setup

### 5.1 Check Python

```bash
python3 --version
```

Check whether Flask is installed:

```bash
python3 -c "import flask; print('Flask:', flask.__version__)"
```

If Flask is missing, install it using APT (recommended for Kali system-level execution):

```bash
sudo apt update
sudo apt install -y python3-flask
```

### Optional: Virtual Environment

Alternatively, use a virtual environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

Install project dependencies:

```bash
pip install -r requirements.txt
```

If `python3-venv` is missing:

```bash
sudo apt install -y python3-venv
```

### 5.2 Install CLI Dependencies

Install the required reconnaissance tools:

```bash
sudo apt update
sudo apt install -y whois dnsutils nmap whatweb nikto nfs-common
```

### 5.3 Verify Dependencies

Run:

```bash
for bin in whois dig nslookup nmap whatweb nikto showmount; do
    command -v "$bin" >/dev/null && echo "OK: $bin" || echo "MISSING: $bin"
done
```

Expected output:

```text
OK: whois
OK: dig
OK: nslookup
OK: nmap
OK: whatweb
OK: nikto
OK: showmount
```

### 5.4 Check Network Interfaces

Before entering a network CIDR or target IP, inspect the available interfaces:

```bash
ip -br a
```

Inspect routing information:

```bash
ip route
```

Identify your authorized lab subnet before starting network discovery.

---

## 6. Run the Application

### Option A: System Flask Installation

Start Flask with elevated privileges when the application requires non-interactive privileged Nmap operations:

```bash
pkill -f "python3 app.py" || true
sudo python3 app.py
```

### Option B: Virtual Environment

If Flask was installed inside `.venv`, use its Python interpreter:

```bash
sudo .venv/bin/python app.py
```

### Open the Dashboard

Open your browser and visit:

**http://127.0.0.1:5050**

Application output files are written to:

```text
~/miniproject
```

> **Important:** Running a Flask development server as root is not recommended for production. Use an isolated lab environment and restrict access to localhost. For production, use a dedicated service account and a carefully configured privileged scanning mechanism.

---

## 7. User Manual

### Step 1 — Passive Reconnaissance

Use the passive reconnaissance section to collect:

- WHOIS registration information.
- DNS A records.
- DNS MX records.
- DNS NS records.
- DNS TXT records.
- RDAP registration information when WHOIS is unavailable.

Certificate Transparency research can be initiated through the crt.sh browser link.

### Step 2 — Configure Lab Network

Enter the authorized private network CIDR.

Example:

```text
192.168.56.0/24
```

Enter the target IP address if required.

Only use addresses belonging to your authorized lab.

### Step 3 — Choose Scan Mode

**Scan All: Enabled**

Runs the complete lab reconnaissance and triage workflow.

**Scan All: Disabled**

Runs targeted checks against selected challenge ports.

When Scan All is enabled, the Challenge Ports selection is disabled.

### Step 4 — Start the Scan

Start the lab scan from the dashboard.

The backend launches background jobs and the frontend periodically retrieves job logs.

Monitor:

- Host discovery.
- Open ports.
- Service versions.
- NSE findings.
- FTP and SMB results.
- Web technology information.
- NFS exports.
- Scan completion status.

### Step 5 — Review Results

Review generated reports and console output.

Do not treat the absence of an automated finding as proof that a vulnerability does not exist.

### Step 6 — Export Evidence

Use the ZIP export functionality to collect available scan artifacts for documentation and further analysis.

---

## 8. Output Artifacts

The application stores generated outputs under:

```text
~/miniproject
```

Expected artifacts include:

| Artifact | Description |
|---|---|
| `whois.txt` | WHOIS and RDAP information |
| `dns_recon.txt` | DNS reconnaissance |
| `hosts.txt` | Host discovery results |
| `quick.txt` | Quick TCP port scan |
| `allports.txt` | Full TCP port scan |
| `ver.txt` | Service and OS detection |
| `scripts.txt` | Default NSE script results |
| `challenge.txt` | Selective challenge-port results |
| `ftp_*.txt` | FTP security checks |
| `smb_*.txt` | SMB security checks |
| `whatweb.txt` | Web technology fingerprinting |
| `nikto.txt` | Web security assessment |
| `nfs_exports.txt` | NFS export enumeration |
| `summary.json` | Structured scan summary |
| ZIP archive | Exported evidence collection |

Actual files depend on the selected scan mode and available tools.

### Summary JSON

The `summary.json` file provides structured information about the scan.

It can be used for:

- Scan result review.
- Evidence organization.
- Reporting.
- Subsequent manual verification.
- False-negative analysis.

---

## 9. False-Negative Analysis

Automated scanning tools cannot identify every vulnerability.

A vulnerability script may return no finding even when the service version or configuration warrants further investigation.

For example, Samba `3.0.20` is historically associated with CVE-2007-2447.

A version match alone is not sufficient to establish exploitability.

### Recommended Verification Workflow

1. Identify the service and version.
2. Check whether the version is genuinely affected.
3. Review vendor advisories and vulnerability databases.
4. Verify relevant configuration and exposure.
5. Compare automated results with manual evidence.
6. Record inconclusive results separately from confirmed findings.

**Important:** A potential vulnerability, a version match, and a confirmed vulnerability are different assessment outcomes.

---

## 10. Dry Runs & Final Evidence

### Dry-Run Testing

Before conducting a full scan:

- Verify Flask starts successfully.
- Confirm all required CLI tools are available.
- Check that the network CIDR is accepted.
- Verify that the target belongs to the authorized lab.
- Test passive reconnaissance.
- Test selective challenge-port mode.
- Confirm live logs are updating.
- Verify ZIP export functionality.

### Final Evidence Collection

For a final assessment, retain:

- Target scope and authorization.
- Scan date and time.
- Network CIDR.
- Selected scan mode.
- Raw Nmap output.
- Service/version information.
- Relevant NSE output.
- False-negative observations.
- Summary JSON.
- Exported ZIP archive.

Preserve raw outputs so findings can be independently reproduced and reviewed.

---

## 11. Troubleshooting

### Flask Module Not Found

```bash
sudo apt install -y python3-flask
```

For virtual environments:

```bash
source .venv/bin/activate
pip install -r requirements.txt
```

### Nmap Permission Errors

Check:

```bash
sudo nmap --version
sudo -n true
```

If `sudo -n true` fails, non-interactive sudo is not configured.

Do not disable authentication or grant unrestricted sudo permissions merely to bypass this issue.

### Missing CLI Tools

Check:

```bash
for bin in whois dig nslookup nmap whatweb nikto showmount; do
    command -v "$bin" || echo "Missing: $bin"
done
```

Install missing packages through APT.

### Port 5050 Already in Use

Check:

```bash
sudo ss -ltnp | grep ':5050'
```

Identify and stop the process only if it belongs to your application.

### No Hosts Found

Check:

```bash
ip -br a
ip route
```

Verify that the entered CIDR matches the authorized lab network.

Also consider host firewall rules and ICMP filtering.

### WHOIS Lookup Fails

The application includes an HTTPS RDAP fallback. Check DNS resolution and HTTPS connectivity if both methods fail.

### Nikto or WhatWeb Missing

Install the corresponding package:

```bash
sudo apt install -y nikto whatweb
```

These checks are optional and depend on the application configuration.

---

## 12. Security Considerations

- Use only authorized targets.
- Keep the application bound to localhost unless remote access is explicitly required.
- Do not expose the Flask development server to public networks.
- Validate all user-supplied IP addresses and CIDR ranges.
- Apply subprocess timeouts.
- Avoid unrestricted command execution.
- Do not disable sudo authentication as a convenience.
- Protect scan artifacts because they may contain sensitive infrastructure information.
- Verify automated findings manually before reporting vulnerabilities.
- Do not perform exploitation or destructive testing through this console.

---

## Project Purpose

The EWB Red Team Triage Console demonstrates practical security assessment workflows by integrating reconnaissance, network discovery, service enumeration, vulnerability triage, and evidence collection into a unified Flask-based interface.

**Focus:** Authorized security testing, reproducible evidence, efficient triage, and responsible vulnerability assessment.

