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

def _parse_ps_hashtable(s):
    """Parse one PowerShell '@{k=v; ...}' default-format string into a dict.

    Pre-ConvertTo-Json hosts (PS 2.0) render objects this way; callers convert
    to real JSON objects at the source instead of storing the string.
    Returns {} when s is not a hashtable string."""
    t = (s or "").strip()
    if not (t.startswith("@{") and t.endswith("}") and len(t) >= 4):
        return {}
    inner = t[2:-1].replace("\r\n", ";").replace("\n", ";")
    m = {}
    for part in inner.split(";"):
        part = part.strip()
        if not part or "=" not in part:
            continue
        k, v = part.split("=", 1)
        k, v = k.strip(), v.strip()
        if len(v) >= 2 and ((v[0] == '"' and v[-1] == '"') or (v[0] == "'" and v[-1] == "'")):
            v = v[1:-1]
        if k:
            m[k] = v
    return m


def _parse_pip_freeze(txt):
    """Parse `pip freeze` output into vendor=pip rows (canonical names only)."""
    rows, seen = [], set()
    for raw in (txt or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("-"):
            continue
        if " @ " in line:  # PEP 508 direct reference: "name @ url"
            name = line.split(" @ ", 1)[0].split("[", 1)[0].strip()
            if not name or any(c in name for c in "/\\: \t"):
                continue
            if name.lower() not in seen:
                seen.add(name.lower())
                rows.append({"name": name, "version": "0", "vendor": "pip"})
            continue
        if "==" in line:
            name, ver = line.split("==", 1)
            name = name.split("[", 1)[0].strip()
            ver = ver.split(";", 1)[0].strip()
            if not name or not ver or any(c in name for c in "/\\: \t@"):
                continue
            if name.lower() not in seen:
                seen.add(name.lower())
                rows.append({"name": name, "version": ver, "vendor": "pip"})
            continue
        if any(c in line for c in "/\\: \t@"):
            continue
        if line.lower() not in seen:
            seen.add(line.lower())
            rows.append({"name": line, "version": "0", "vendor": "pip"})
    return rows


def _collect_pip(out, seen):
    """Append `pip freeze` rows from every interpreter present (fail-soft)."""
    candidates = [
        (["pip3", "freeze", "--all"], "pip3"),
        (["pip", "freeze", "--all"], "pip"),
        (["python3", "-m", "pip", "freeze", "--all"], "python3"),
        (["python", "-m", "pip", "freeze", "--all"], "python"),
    ]
    for argv, bin_ in candidates:
        try:
            txt = subprocess.check_output(argv, text=True, timeout=30)
        except Exception:
            continue
        for r in _parse_pip_freeze(txt):
            if r["name"].lower() not in seen:
                seen.add(r["name"].lower())
                out.append(r)


def _collect_npm(out, seen):
    """Append `npm ls -g --depth=0 --json` globals (fail-soft)."""
    try:
        txt = subprocess.check_output(["npm", "ls", "-g", "--depth=0", "--json"], text=True, timeout=60)
        data = json.loads(txt)
        for name, meta in (data.get("dependencies") or {}).items():
            name = (name or "").strip()
            if not name or name.lower() in seen:
                continue
            ver = str((meta or {}).get("version") or "0").strip() or "0"
            seen.add(name.lower())
            out.append({"name": name, "version": ver, "vendor": "npm"})
    except Exception:
        pass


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
            ps = "Get-ItemProperty HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\* | Select-Object DisplayName, DisplayVersion, Publisher | ConvertTo-Json -Depth 2"
            try:
                txt = subprocess.check_output(["powershell", "-Command", ps], text=True, timeout=8)
                import json as js
                data = js.loads(txt)
                if isinstance(data, dict): data=[data]
                for d in data:
                    if d.get("DisplayName"):
                        out.append({"name": d["DisplayName"], "version": str(d.get("DisplayVersion") or "0"), "vendor": d.get("Publisher") or "windows"})
            except Exception:
                # PS 2.0 fallback: no ConvertTo-Json — output degrades to
                # '@{DisplayName=...; ...}' lines. Parse to real objects;
                # never store the hashtable string itself.
                try:
                    txt2 = subprocess.check_output(["powershell", "-Command",
                        "Get-ItemProperty HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\* | Select-Object DisplayName, DisplayVersion, Publisher"],
                        text=True, timeout=8)
                    for line in txt2.splitlines():
                        line = line.strip()
                        if "@{" not in line:
                            continue
                        m = _parse_ps_hashtable(line[line.index("@{"):])
                        if m.get("DisplayName"):
                            out.append({"name": m["DisplayName"], "version": m.get("DisplayVersion") or "0", "vendor": m.get("Publisher") or "windows"})
                except Exception: pass
        # Additive language ecosystems (fail-soft; vendor is free-form server-side).
        try:
            seen = {str(r.get("name", "")).lower() for r in out if r.get("name")}
            _collect_pip(out, seen)
            _collect_npm(out, seen)
        except Exception: pass
    except Exception as e:
        out.append({"error": str(e)})
    return out[:800]  # cap (raised: pip/npm rows are additive)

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
