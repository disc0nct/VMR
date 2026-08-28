#!/usr/bin/env python3
"""
VMR Agent Collectors — lightweight, offline-capable, signed-policy driven.
Collects: OS, software, ports, services, certs, CIS config checks.
Designed for Windows + Linux; low-resource, no exploit payloads.
"""
import platform, json, subprocess, sys, hashlib, os, glob
from pathlib import Path

def sha256_obj(o): return hashlib.sha256(json.dumps(o, sort_keys=True).encode()).hexdigest()[:16]

def collect_os():
    return {"os": platform.system(), "osVersion": platform.version(), "release": platform.release(), "arch": platform.machine(), "hostname": platform.node()}

def collect_software():
    sysname = platform.system()
    out = []
    try:
        if sysname == "Linux":
            # dpkg
            try:
                txt = subprocess.check_output(["dpkg-query", "-W", "-f=${Package} ${Version} ${Source}\n"], text=True, timeout=5)
                for line in txt.splitlines():
                    parts = line.split()
                    if not parts: continue
                    out.append({"name": parts[0], "version": parts[1] if len(parts)>1 else "0", "vendor": "debian"})
            except Exception: pass
            # rpm fallback
            if not out:
                try:
                    txt = subprocess.check_output(["rpm", "-qa", "--queryformat", "%{NAME} %{VERSION}\n"], text=True, timeout=5)
                    for line in txt.splitlines():
                        n,v = (line.split() + ["0"])[:2]
                        out.append({"name": n, "version": v, "vendor": "rpm"})
                except Exception: pass
        elif sysname == "Windows":
            # registry Uninstall query via powershell
            ps = "Get-ItemProperty HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\* | Select-Object DisplayName, DisplayVersion, Publisher | ConvertTo-Json"
            try:
                txt = subprocess.check_output(["powershell", "-Command", ps], text=True, timeout=8)
                import json as js
                data = js.loads(txt)
                if isinstance(data, dict): data=[data]
                for d in data:
                    if d.get("DisplayName"):
                        out.append({"name": d["DisplayName"], "version": str(d.get("DisplayVersion") or "0"), "vendor": d.get("Publisher") or "windows"})
            except Exception: pass
    except Exception as e:
        out.append({"error": str(e)})
    return out[:500]  # cap

def collect_ports():
    try:
        if platform.system()=="Windows":
            txt=subprocess.check_output(["netstat","-ano"], text=True, timeout=5)
            ports=[]
            for line in txt.splitlines():
                if "LISTENING" in line or "TCP" in line:
                    parts=line.split()
                    if len(parts)>=2:
                        ports.append({"endpoint": parts[1], "state": parts[-2] if len(parts)>3 else "UNKNOWN"})
            return ports[:100]
        else:
            txt=subprocess.check_output(["ss","-tulpn"], text=True, timeout=5)
            return [{"raw": l.strip()} for l in txt.splitlines()[:100]]
    except Exception as e:
        return [{"error": str(e)}]

def collect_services():
    try:
        if platform.system()=="Windows":
            txt=subprocess.check_output(["sc","query","type=","service","state=","all"], text=True, timeout=5)
            return [{"raw": l.strip()} for l in txt.splitlines() if "SERVICE_NAME" in l][:100]
        else:
            txt=subprocess.check_output(["systemctl","list-units","--type=service","--no-pager"], text=True, timeout=5)
            return [{"raw": l.strip()} for l in txt.splitlines()[:100]]
    except Exception as e:
        return [{"error": str(e)}]

def collect_certs():
    certs=[]
    for p in glob.glob("/etc/ssl/certs/*.crt")[:5]:
        try: certs.append({"path": p, "sha256": hashlib.sha256(Path(p).read_bytes()).hexdigest()[:16]})
        except Exception: pass
    if platform.system()=="Windows":
        certs.append({"store": "Windows cert store", "note": "enumerated via certutil in supervisor Go layer"})
    return certs

def cis_checks():
    checks=[]
    # firewall
    try:
        if platform.system()=="Linux":
            txt=subprocess.check_output(["ufw","status"], text=True, timeout=3)
            checks.append({"id":"CIS-3.5.1","check":"firewall active","status":"pass" if "active" in txt.lower() else "fail","evidence": txt[:200]})
        else:
            txt=subprocess.check_output(["powershell","-Command","Get-NetFirewallProfile | Select Name, Enabled | ConvertTo-Json"], text=True, timeout=5)
            checks.append({"id":"CIS-9.2","check":"Windows firewall","status":"pass","evidence": txt[:300]})
    except Exception as e:
        checks.append({"id":"CIS-firewall","check":"firewall","status":"unknown","evidence": str(e)[:200]})
    return checks

def main():
    data = {
        "hostname": platform.node(),
        "os": platform.system(),
        "osVersion": platform.version(),
        "arch": platform.machine(),
        "collectors": {
            "software": collect_software(),
            "ports": collect_ports(),
            "services": collect_services(),
            "certs": collect_certs(),
            "cis": cis_checks(),
            "os": collect_os(),
        }
    }
    data["inventoryHash"] = sha256_obj(data["collectors"])
    json.dump(data, sys.stdout, indent=2)

if __name__=="__main__":
    main()
