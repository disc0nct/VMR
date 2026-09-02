#!/usr/bin/env python3
"""
Sign Ansible playbooks with Ed25519 using backend/data/pki/commands.ed25519.json
- Signs each *.yml -> *.yml.sig (base64 of raw signature)
- Verifies with --verify
Air-gapped: no network, deterministic.

Key file format (same as backend/src/lib/pki.ts):
  { "publicKeyB64": "<base64url x>", "privateKeyB64": "<base64url d>" }
where x,d are raw Ed25519 JWK params (32 bytes each, base64url).

Signature:
  ed25519.Sign(fileBytes) -> raw 64 bytes -> base64 stored in .sig
  verify: ed25519.Verify(publicKey, fileBytes, sigBytes)

Usage:
  python ansible/scripts/sign_playbooks.py ansible/playbooks/*.yml
  python ansible/scripts/sign_playbooks.py --verify ansible/playbooks/windows_patch.yml
  python ansible/scripts/sign_playbooks.py --verify-all
"""
import argparse
import base64
import json
import os
import sys
from pathlib import Path

# Try cryptography, else fallback to PyNaCl, else pure? We prefer cryptography.

def b64url_decode(s: str) -> bytes:
    # add padding
    pad = '=' * (-len(s) % 4)
    return base64.urlsafe_b64decode(s + pad)

def load_keypair():
    candidates = [
        Path("backend/data/pki/commands.ed25519.json"),
        Path("data/pki/commands.ed25519.json"),
        Path.cwd() / "backend" / "data" / "pki" / "commands.ed25519.json",
        Path.cwd() / "data" / "pki" / "commands.ed25519.json",
        Path(__file__).resolve().parents[2] / "backend" / "data" / "pki" / "commands.ed25519.json",
        Path(__file__).resolve().parents[2] / "data" / "pki" / "commands.ed25519.json",
        Path(os.environ.get("VMR_KEY_PATH", "")) if os.environ.get("VMR_KEY_PATH") else None,
    ]
    candidates = [c for c in candidates if c is not None]
    for p in candidates:
        if p.exists():
            try:
                j = json.loads(p.read_text(encoding="utf-8"))
                pub_b64 = j.get("publicKeyB64") or j.get("x")
                priv_b64 = j.get("privateKeyB64") or j.get("d")
                if pub_b64 and priv_b64:
                    pub = b64url_decode(pub_b64)
                    priv = b64url_decode(priv_b64)
                    if len(pub) == 32 and len(priv) == 32:
                        return pub, priv, str(p)
            except Exception as e:
                print(f"[warn] failed to parse key at {p}: {e}", file=sys.stderr)
                continue
    print("[error] No Ed25519 key found. Expected backend/data/pki/commands.ed25519.json", file=sys.stderr)
    print("        Run backend once (it auto-generates) or set VMR_KEY_PATH", file=sys.stderr)
    sys.exit(2)

def sign_bytes(priv: bytes, pub: bytes, data: bytes) -> bytes:
    # Use cryptography if available
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        key = Ed25519PrivateKey.from_private_bytes(priv)
        return key.sign(data)
    except ImportError:
        pass
    try:
        import nacl.signing
        key = nacl.signing.SigningKey(priv)
        signed = key.sign(data)
        return signed.signature
    except ImportError:
        pass
    # Pure fallback: try using Node? not available. Error.
    print("[error] No Ed25519 lib: pip install cryptography or pynacl", file=sys.stderr)
    sys.exit(3)

def verify_bytes(pub: bytes, data: bytes, sig: bytes) -> bool:
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        key = Ed25519PublicKey.from_public_bytes(pub)
        key.verify(sig, data)
        return True
    except ImportError:
        pass
    except Exception:
        return False
    try:
        import nacl.signing
        key = nacl.signing.VerifyKey(pub)
        key.verify(data, sig)
        return True
    except ImportError:
        pass
    except Exception:
        return False
    print("[error] No Ed25519 lib for verify: pip install cryptography or pynacl", file=sys.stderr)
    sys.exit(3)

def sign_file(pub, priv, path: Path):
    data = path.read_bytes()
    sig = sign_bytes(priv, pub, data)
    sig_b64 = base64.b64encode(sig).decode("ascii")
    sig_path = Path(str(path) + ".sig")
    sig_path.write_text(sig_b64, encoding="utf-8")
    print(f"[sign] {path} -> {sig_path} ({len(sig_b64)} b64)")
    return sig_path

def verify_file(pub, data_path: Path) -> bool:
    sig_path = Path(str(data_path) + ".sig")
    if not sig_path.exists():
        print(f"[verify] FAIL {data_path}: missing {sig_path}", file=sys.stderr)
        return False
    data = data_path.read_bytes()
    sig_b64 = sig_path.read_text(encoding="utf-8").strip()
    try:
        sig = base64.b64decode(sig_b64)
    except Exception:
        # try urlsafe
        sig = b64url_decode(sig_b64.replace("ed25519:", ""))
    ok = verify_bytes(pub, data, sig)
    print(f"[verify] {'OK' if ok else 'FAIL'} {data_path} (sig {sig_path})")
    return ok

def main():
    parser = argparse.ArgumentParser(description="VMR Ed25519 playbook signer")
    parser.add_argument("files", nargs="*", help="playbook *.yml files to sign")
    parser.add_argument("--verify", type=str, help="verify single file (path to .yml)")
    parser.add_argument("--verify-all", action="store_true", help="verify all playbooks/*.yml")
    parser.add_argument("--key", type=str, help="override key path")
    args = parser.parse_args()

    if args.key:
        os.environ["VMR_KEY_PATH"] = args.key

    pub, priv, key_path = load_keypair()
    print(f"[info] using key {key_path} pub={base64.urlsafe_b64encode(pub).decode()[:12]}...")

    if args.verify:
        p = Path(args.verify)
        ok = verify_file(pub, p)
        sys.exit(0 if ok else 1)

    if args.verify_all:
        playbooks = list(Path("ansible/playbooks").glob("*.yml"))
        if not playbooks:
            playbooks = list(Path("playbooks").glob("*.yml"))
        if not playbooks:
            # also try absolute
            playbooks = list((Path.cwd() / "ansible" / "playbooks").glob("*.yml"))
        if not playbooks:
            print("[error] no playbooks found for --verify-all", file=sys.stderr)
            sys.exit(1)
        all_ok = True
        for pb in playbooks:
            if not verify_file(pub, pb):
                all_ok = False
        sys.exit(0 if all_ok else 1)

    if args.files:
        for f in args.files:
            p = Path(f)
            if not p.exists():
                print(f"[error] file not found: {p}", file=sys.stderr)
                sys.exit(1)
            sign_file(pub, priv, p)
        sys.exit(0)

    # default: sign all playbooks
    playbooks = list(Path("ansible/playbooks").glob("*.yml"))
    if not playbooks:
        playbooks = list((Path.cwd() / "ansible" / "playbooks").glob("*.yml"))
    if not playbooks:
        print("[error] no files given and no ansible/playbooks/*.yml found", file=sys.stderr)
        parser.print_help()
        sys.exit(1)
    for pb in playbooks:
        sign_file(pub, priv, pb)

if __name__ == "__main__":
    main()
