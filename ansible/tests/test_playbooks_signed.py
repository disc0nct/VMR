#!/usr/bin/env python3
"""
Test that all playbooks are signed (.sig exists and verifies with Ed25519).
Compatible with `python -m pytest ansible/tests/test_playbooks_signed.py -v`
and direct `python ansible/tests/test_playbooks_signed.py`.

Air-gapped: uses same key as sign_playbooks.py (backend/data/pki/commands.ed25519.json).
"""
import base64
import json
import sys
from pathlib import Path

def b64url_decode(s: str) -> bytes:
    pad = '=' * (-len(s) % 4)
    return base64.urlsafe_b64decode(s + pad)

def load_pub():
    candidates = [
        Path("backend/data/pki/commands.ed25519.json"),
        Path("data/pki/commands.ed25519.json"),
        Path.cwd() / "backend" / "data" / "pki" / "commands.ed25519.json",
        Path(__file__).resolve().parents[2] / "backend" / "data" / "pki" / "commands.ed25519.json",
    ]
    for p in candidates:
        if p.exists():
            j = json.loads(p.read_text(encoding="utf-8"))
            pub_b64 = j.get("publicKeyB64") or j.get("x")
            if pub_b64:
                return b64url_decode(pub_b64)
    raise FileNotFoundError("public key not found at backend/data/pki/commands.ed25519.json")

def verify(pub, data: bytes, sig_b64: str) -> bool:
    try:
        sig = base64.b64decode(sig_b64.strip())
    except Exception:
        sig = b64url_decode(sig_b64.strip().replace("ed25519:", ""))
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        Ed25519PublicKey.from_public_bytes(pub).verify(sig, data)
        return True
    except ImportError:
        import nacl.signing
        nacl.signing.VerifyKey(pub).verify(data, sig)
        return True
    except Exception:
        return False

def test_all_playbooks_signed():
    pub = load_pub()
    # locate playbooks dir
    candidates = [
        Path("ansible/playbooks"),
        Path.cwd() / "ansible" / "playbooks",
        Path(__file__).resolve().parents[1] / "playbooks",
    ]
    playbooks_dir = None
    for c in candidates:
        if c.exists():
            playbooks_dir = c
            break
    assert playbooks_dir is not None, "ansible/playbooks directory not found"
    playbooks = list(playbooks_dir.glob("*.yml"))
    # require at least 5 playbooks per spec
    assert len(playbooks) >= 5, f"expected >=5 playbooks, found {len(playbooks)}: {playbooks}"
    expected = {"windows_patch.yml", "linux_patch.yml", "application_update.yml", "precheck.yml", "postcheck.yml", "validation.yml", "rollback.yml"}
    found_names = {p.name for p in playbooks}
    for e in expected:
        assert e in found_names, f"missing expected playbook {e} (found {found_names})"

    # each must have .sig and verify
    failures = []
    for pb in playbooks:
        sig_path = Path(str(pb) + ".sig")
        assert sig_path.exists(), f"missing signature {sig_path} — run python ansible/scripts/sign_playbooks.py {pb}"
        data = pb.read_bytes()
        sig_b64 = sig_path.read_text(encoding="utf-8").strip()
        ok = verify(pub, data, sig_b64)
        if not ok:
            failures.append(str(pb))
        assert ok, f"signature verify failed for {pb}"
    assert not failures, f"verify failed for {failures}"

    # also verify inventory and roles exist
    inventory = Path("ansible/inventory/vmr_inventory.py")
    if not inventory.exists():
        inventory = Path.cwd() / "ansible" / "inventory" / "vmr_inventory.py"
    assert inventory.exists(), "ansible/inventory/vmr_inventory.py missing"
    # inventory should be executable and fetch via VMR_TOKEN
    content = inventory.read_text(encoding="utf-8")
    assert "VMR_TOKEN" in content, "inventory missing VMR_TOKEN"
    assert "VMR_API" in content or "/api/v1/devices" in content, "inventory missing API fetch"

    # roles
    for role in ["vmr_common", "vmr_precheck", "vmr_postcheck"]:
        p = Path(f"ansible/roles/{role}/tasks/main.yml")
        if not p.exists():
            p = Path.cwd() / f"ansible/roles/{role}/tasks/main.yml"
        assert p.exists(), f"role {role} missing at ansible/roles/{role}/tasks/main.yml"
        txt = p.read_text(encoding="utf-8")
        assert "vmr" in txt.lower() or "precheck" in txt.lower() or "postcheck" in txt.lower(), f"role {role} content too minimal"

if __name__ == "__main__":
    # allow running without pytest
    try:
        test_all_playbooks_signed()
        print("[PASS] all playbooks signed and verified")
        sys.exit(0)
    except AssertionError as e:
        print(f"[FAIL] {e}", file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        print(f"[ERROR] {e}", file=sys.stderr)
        sys.exit(2)
