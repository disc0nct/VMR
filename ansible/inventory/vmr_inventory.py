#!/usr/bin/env python3
"""
VMR dynamic inventory — reads GET /api/v1/devices via VMR_TOKEN.
Air-gapped: if VMR_API unreachable, returns empty group but never crashes.
Usage:
  VMR_API=http://localhost:3001/api/v1 VMR_TOKEN=xxx python inventory/vmr_inventory.py --list
  ansible-inventory -i inventory/vmr_inventory.py --list --yaml
Groups by device.group and OS (windows/linux) for vmr_limit filtering.
"""
import json
import os
import sys

try:
    import requests
except ImportError:
    requests = None  # fallback to empty inventory if not installed

VMR_API = os.environ.get("VMR_API", os.environ.get("VMR_API_URL", "http://localhost:3001/api/v1"))
VMR_TOKEN = os.environ.get("VMR_TOKEN", os.environ.get("VMR_API_TOKEN", os.environ.get("ENROLL_TOKEN", "")))

# allow group filter via env or CLI arg
GROUP_FILTER = os.environ.get("VMR_GROUP", "")

def fetch_devices():
    if requests is None:
        return []
    # support both /devices and /agents/devices
    endpoints = [f"{VMR_API.rstrip('/')}/devices", f"{VMR_API.rstrip('/')}/agents"]
    headers = {}
    if VMR_TOKEN:
        headers["Authorization"] = f"Bearer {VMR_TOKEN}"
    for url in endpoints:
        try:
            r = requests.get(url, headers=headers, timeout=5)
            if r.status_code == 200:
                j = r.json()
                # backend returns {devices: [...]} or {data: [...]} or list
                if isinstance(j, dict):
                    if "devices" in j and isinstance(j["devices"], list):
                        return j["devices"]
                    if "data" in j and isinstance(j["data"], list):
                        return j["data"]
                    if "agents" in j and isinstance(j["agents"], list):
                        return j["agents"]
                    # single device?
                    if "id" in j and "hostname" in j:
                        return [j]
                if isinstance(j, list):
                    return j
        except Exception:
            continue
    return []

def build_inventory(devices):
    all_hosts = []
    groups: dict = {}
    hostvars: dict = {}
    for d in devices:
        hostname = d.get("hostname") or d.get("id") or d.get("name")
        if not hostname:
            continue
        # optionally filter by group query ?group=
        if GROUP_FILTER and d.get("group") != GROUP_FILTER and GROUP_FILTER not in str(d.get("hostname", "")):
            continue
        all_hosts.append(hostname)
        hv = {
            "ansible_host": d.get("ip") or d.get("address") or hostname,
            "vmr_device_id": d.get("id"),
            "vmr_group": d.get("group", "default"),
            "vmr_os": d.get("os", d.get("osFamily", "linux")),
            "vmr_criticality": d.get("criticality", 2),
        }
        hostvars[hostname] = hv
        # group by device.group
        grp = d.get("group") or "default"
        groups.setdefault(grp, {"hosts": []})
        groups[grp]["hosts"].append(hostname)
        # also group by os family
        osf = (d.get("os") or d.get("osFamily") or "linux").lower()
        if "win" in osf:
            groups.setdefault("windows", {"hosts": []})
            groups["windows"]["hosts"].append(hostname)
        elif "linux" in osf or "ubuntu" in osf or "debian" in osf or "rhel" in osf or "redhat" in osf:
            groups.setdefault("linux", {"hosts": []})
            groups["linux"]["hosts"].append(hostname)

    inventory = {
        "all": {"hosts": all_hosts, "vars": {"vmr_api": VMR_API}},
        "_meta": {"hostvars": hostvars},
    }
    for g, v in groups.items():
        inventory[g] = v
    return inventory

def main():
    # ansible calls with --list or --host <host>
    if len(sys.argv) > 1 and sys.argv[1] == "--host":
        # legacy per-host vars; return empty
        print(json.dumps({}))
        return
    devices = fetch_devices()
    inv = build_inventory(devices)
    # pretty print
    json.dump(inv, sys.stdout, indent=2)
    sys.stdout.write("\n")

if __name__ == "__main__":
    main()
