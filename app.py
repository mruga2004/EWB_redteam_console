import ipaddress
import json
import re
import shutil
import subprocess
import threading
import urllib.request
import uuid
import zipfile
from pathlib import Path
from flask import Flask, jsonify, request, send_file, send_from_directory

app = Flask(__name__, static_folder=".", static_url_path="")

MINIPROJECT = Path.home() / "miniproject"
MINIPROJECT.mkdir(parents=True, exist_ok=True)

JOBS: dict[str, dict] = {}
JOBS_LOCK = threading.Lock()

DOMAIN_RE = re.compile(r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.[A-Za-z0-9-]{1,63})+$")
CIDR_RE = re.compile(r"^(\d{1,3}\.){3}\d{1,3}(/\d{1,2})?$")
ALLOWED_CHALLENGE_PORTS = {23, 1524, 2049, 3306, 5900, 6667}


def is_private_target(target: str) -> bool:
    try:
        if "/" in target:
            return ipaddress.ip_network(target, strict=False).is_private
        return ipaddress.ip_address(target).is_private
    except ValueError:
        return False


def append_log(job_id: str, line: str) -> None:
    with JOBS_LOCK:
        JOBS[job_id]["logs"].append(line)


def set_status(job_id: str, status: str, extra: dict | None = None) -> None:
    with JOBS_LOCK:
        JOBS[job_id]["status"] = status
        if extra:
            JOBS[job_id].update(extra)


def run_cmd(
    job_id: str,
    cmd: list[str],
    outfile: Path | None = None,
    timeout: int = 300,
) -> tuple[int, str]:
    append_log(job_id, f"$ {' '.join(cmd)}")
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        combined = (proc.stdout or "") + (("\n" + proc.stderr) if proc.stderr else "")
        if outfile is not None:
            outfile.write_text(proc.stdout or "", errors="ignore")
        for line in combined.splitlines()[-60:]:
            append_log(job_id, line)
        return proc.returncode, combined
    except subprocess.TimeoutExpired:
        msg = f"[TIMEOUT] Command exceeded {timeout}s"
        append_log(job_id, msg)
        return 124, msg
    except FileNotFoundError:
        msg = f"[MISSING] Tool not found: {cmd[0]}"
        append_log(job_id, msg)
        return 127, msg


def parse_nmap_ports(path: Path) -> list[dict]:
    if not path.exists():
        return []
    port_re = re.compile(r"^(\d+)/(tcp|udp)\s+(open|filtered|closed)\s+(\S+)(?:\s+(.*))?$")
    rows = []
    for line in path.read_text(errors="ignore").splitlines():
        m = port_re.match(line.strip())
        if m and m.group(3) == "open":
            rows.append({
                "port": int(m.group(1)),
                "proto": m.group(2),
                "service": m.group(4),
                "version": (m.group(5) or "").strip(),
            })
    return rows


def fetch_rdap(domain: str) -> str:
    tld = domain.rsplit(".", 1)[-1]
    urls = (
        [f"https://rdap.verisign.com/com/v1/domain/{domain}", f"https://rdap.org/domain/{domain}"]
        if tld == "com"
        else [f"https://rdap.org/domain/{domain}"]
    )
    last_err = None
    for url in urls:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "ewb-lab-check/1.0"})
            with urllib.request.urlopen(req, timeout=20) as resp:
                return resp.read().decode("utf-8", errors="ignore")
        except Exception as exc:
            last_err = exc
    raise RuntimeError(f"RDAP lookup failed: {last_err}")


def run_passive_job(job_id: str, domain: str) -> None:
    set_status(job_id, "running", {"phase": "Phase 1: Passive Recon"})
    whois_path = MINIPROJECT / "whois.txt"
    rc, out = run_cmd(job_id, ["whois", domain], outfile=whois_path, timeout=30)

    if rc != 0 or not out.strip() or "Network is unreachable" in out or "timed out" in out.lower():
        append_log(job_id, "[FALLBACK] Port 43 whois unavailable; trying RDAP over HTTPS...")
        try:
            rdap_text = fetch_rdap(domain)
            whois_path.write_text(rdap_text + "\n")
            for line in rdap_text.splitlines()[:40]:
                append_log(job_id, line)
        except Exception as exc:
            append_log(job_id, f"[RDAP ERROR] {exc}")

    dns_lines = []
    for rtype in ["A", "MX", "NS", "TXT"]:
        _, dns_out = run_cmd(job_id, ["dig", domain, rtype, "+short"], timeout=15)
        dns_lines.append(f"=== {rtype} ===\n{dns_out.strip()}")
    _, ns_out = run_cmd(job_id, ["nslookup", domain], timeout=15)
    dns_lines.append(f"=== nslookup ===\n{ns_out.strip()}")
    (MINIPROJECT / "dns_recon.txt").write_text("\n\n".join(dns_lines) + "\n")

    set_status(job_id, "done", {"phase": "Completed"})


def run_lab_job(
    job_id: str,
    network: str,
    target_ip: str,
    challenge_ports: list[int],
    include_nikto: bool,
    scan_all: bool = True,
) -> None:
    set_status(job_id, "running", {"phase": "Connection Check"})

    run_cmd(
        job_id,
        ["sudo", "-n", "nmap", "-sn", network, "-oN", str(MINIPROJECT / "hosts.txt")],
        timeout=120,
    )

    if not target_ip:
        set_status(job_id, "done", {"phase": "Host Discovery Only"})
        return

    rc, _ = run_cmd(job_id, ["ping", "-c", "4", target_ip], timeout=20)
    with JOBS_LOCK:
        JOBS[job_id]["reachable"] = rc == 0

    chosen = [p for p in challenge_ports if p in ALLOWED_CHALLENGE_PORTS][:3]

    if not scan_all:
        ports_to_scan = chosen or [23]
        set_status(job_id, "running", {"phase": f"Challenge Ports Only: {ports_to_scan}"})
        run_cmd(
            job_id,
            [
                "nmap",
                "-sV",
                "-p",
                ",".join(str(p) for p in ports_to_scan),
                target_ip,
                "-oN",
                str(MINIPROJECT / "challenge.txt"),
            ],
            timeout=180,
        )
        if 2049 in ports_to_scan and shutil.which("showmount"):
            run_cmd(job_id, ["showmount", "-e", target_ip], outfile=MINIPROJECT / "nfs_exports.txt", timeout=30)

        challenge_ports_parsed = parse_nmap_ports(MINIPROJECT / "challenge.txt")
        summary = {
            "target": target_ip,
            "network": network,
            "scan_all": False,
            "challenge_ports": ports_to_scan,
            "quick_open_count": 0,
            "all_open_count": 0,
            "missed_by_quick": [],
            "versions": challenge_ports_parsed,
            "false_negatives": [],
        }
        (MINIPROJECT / "summary.json").write_text(json.dumps(summary, indent=2))
        set_status(job_id, "done", {"phase": "Completed (Challenge Ports Only)", "summary": summary})
        return

    steps = [
        ("Task 5.2: Quick Scan", ["nmap", target_ip, "-oN", str(MINIPROJECT / "quick.txt")], 180),
        ("Task 5.3: All Ports", ["sudo", "-n", "nmap", "-sS", "-p-", target_ip, "-oN", str(MINIPROJECT / "allports.txt")], 420),
        ("Task 5.4: Versions & OS", ["sudo", "-n", "nmap", "-sV", "-O", "-p", "21,22,23,25,80,139,445,3306", target_ip, "-oN", str(MINIPROJECT / "ver.txt")], 240),
        ("Task 5.5: Default Scripts", ["nmap", "-sC", "-sV", "-p", "21,22,80,445", target_ip, "-oN", str(MINIPROJECT / "scripts.txt")], 240),
        ("FTP Anonymous Check", ["nmap", "--script", "ftp-anon", "-p", "21", target_ip, "-oN", str(MINIPROJECT / "ftp_anon.txt")], 120),
        ("vsFTPd Script Check", ["nmap", "--script", "ftp-vsftpd-backdoor", "-p", "21", target_ip, "-oN", str(MINIPROJECT / "ftp_vuln.txt")], 120),
        ("SMB OS Discovery", ["nmap", "--script", "smb-os-discovery", "-p", "445", target_ip, "-oN", str(MINIPROJECT / "smb_os.txt")], 120),
        ("SMB Vuln Scripts", ["sudo", "-n", "nmap", "--script", "smb-vuln*", "-p", "139,445", target_ip, "-oN", str(MINIPROJECT / "smb_vuln.txt")], 180),
    ]
    for phase, cmd, timeout in steps:
        set_status(job_id, "running", {"phase": phase})
        run_cmd(job_id, cmd, timeout=timeout)

    if shutil.which("whatweb"):
        run_cmd(job_id, ["whatweb", f"http://{target_ip}"], outfile=MINIPROJECT / "whatweb.txt", timeout=90)
    if include_nikto and shutil.which("nikto"):
        run_cmd(
            job_id,
            ["nikto", "-h", f"http://{target_ip}", "-maxtime", "180s", "-ask", "no", "-o", str(MINIPROJECT / "nikto.txt")],
            timeout=210,
        )

    if chosen:
        set_status(job_id, "running", {"phase": f"Challenge Services: {chosen}"})
        run_cmd(
            job_id,
            ["nmap", "-sV", "-p", ",".join(str(p) for p in chosen), target_ip, "-oN", str(MINIPROJECT / "challenge.txt")],
            timeout=180,
        )
        if 2049 in chosen and shutil.which("showmount"):
            run_cmd(job_id, ["showmount", "-e", target_ip], outfile=MINIPROJECT / "nfs_exports.txt", timeout=30)

    quick_ports = parse_nmap_ports(MINIPROJECT / "quick.txt")
    all_ports = parse_nmap_ports(MINIPROJECT / "allports.txt")
    ver_ports = parse_nmap_ports(MINIPROJECT / "ver.txt")
    quick_set = {r["port"] for r in quick_ports}

    smb_text = (MINIPROJECT / "smb_os.txt").read_text(errors="ignore") if (MINIPROJECT / "smb_os.txt").exists() else ""
    false_negatives = []
    if "3.0.20" in smb_text or any("3.0.20" in r["version"] for r in ver_ports):
        false_negatives.append({
            "service": "Samba 3.0.20-Debian (139/445)",
            "cve": "CVE-2007-2447",
            "note": "smb-vuln* can return no alert; verify manually on NVD.",
        })

    summary = {
        "target": target_ip,
        "network": network,
        "scan_all": True,
        "quick_open_count": len(quick_ports),
        "all_open_count": len(all_ports),
        "missed_by_quick": [r for r in all_ports if r["port"] not in quick_set],
        "versions": ver_ports,
        "false_negatives": false_negatives,
    }
    (MINIPROJECT / "summary.json").write_text(json.dumps(summary, indent=2))
    set_status(job_id, "done", {"phase": "Completed", "summary": summary})


@app.route("/")
def index():
    return send_from_directory(".", "index.html")


@app.post("/api/passive")
def api_passive():
    data = request.get_json(force=True)
    domain = (data.get("domain") or "nmap.org").strip().lower()
    if not DOMAIN_RE.match(domain):
        return jsonify({"error": "Invalid domain"}), 400
    job_id = str(uuid.uuid4())[:8]
    with JOBS_LOCK:
        JOBS[job_id] = {"id": job_id, "mode": "passive", "status": "queued", "phase": "Queued", "logs": []}
    threading.Thread(target=run_passive_job, args=(job_id, domain), daemon=True).start()
    return jsonify({"job_id": job_id})


@app.post("/api/lab")
def api_lab():
    data = request.get_json(force=True)
    network = (data.get("network") or "192.168.56.0/24").strip()
    target_ip = (data.get("target_ip") or "").strip()
    allow_public = bool(data.get("allow_public", False))
    include_nikto = bool(data.get("include_nikto", True))
    scan_all = bool(data.get("scan_all", True))
    raw_ports = data.get("challenge_ports")
    challenge_ports = [int(x) for x in (raw_ports if raw_ports is not None else [23, 1524, 2049])]

    if not CIDR_RE.match(network):
        return jsonify({"error": "Invalid network CIDR"}), 400
    if not allow_public and not is_private_target(network):
        return jsonify({"error": "Blocked non-RFC1918 network"}), 400
    if target_ip and not allow_public and not is_private_target(target_ip):
        return jsonify({"error": "Blocked non-RFC1918 target IP"}), 400

    job_id = str(uuid.uuid4())[:8]
    with JOBS_LOCK:
        JOBS[job_id] = {
            "id": job_id,
            "mode": "lab",
            "status": "queued",
            "phase": "Queued",
            "logs": [],
            "reachable": None,
        }
    threading.Thread(
        target=run_lab_job,
        args=(job_id, network, target_ip, challenge_ports, include_nikto, scan_all),
        daemon=True,
    ).start()
    return jsonify({"job_id": job_id})


@app.get("/api/job/<job_id>")
def api_job(job_id: str):
    with JOBS_LOCK:
        job = JOBS.get(job_id)
        if not job:
            return jsonify({"error": "Not found"}), 404
        return jsonify(job)


@app.get("/api/export-zip")
def api_export_zip():
    student = re.sub(r"[^A-Za-z0-9_-]", "", request.args.get("name", "Mruga_Gajjar")) or "Student"
    zip_path = Path("/tmp") / f"{student}_MiniProject.zip"
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        for p in sorted(MINIPROJECT.iterdir()):
            if p.is_file() and p.suffix in {".txt", ".png", ".pdf", ".json"}:
                zf.write(p, arcname=f"miniproject/{p.name}")
    return send_file(zip_path, as_attachment=True, download_name=zip_path.name)


if __name__ == "__main__":
    print(f"Saving outputs to {MINIPROJECT}")
    app.run(host="127.0.0.1", port=5050, debug=False)
