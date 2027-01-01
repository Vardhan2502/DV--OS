#!/usr/bin/env python3
"""Offline Ed25519 keygen / signing / verification tool for DV--OS dvos.cfg.

Uses system python3 `cryptography` (no custom cryptography).
Produces a raw 64-byte Ed25519 signature over the exact bytes of dvos.cfg,
matching Monocypher's `crypto_ed25519_check`.

Private keys must NEVER be stored inside the repository.
"""

import argparse
import os
import sys
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def _reject_inside_repo(path: Path, label: str) -> None:
    resolved = path.resolve()
    try:
        resolved.relative_to(REPO_ROOT)
    except ValueError:
        return
    raise SystemExit(f"ERROR: refusing to place {label} inside repository: {resolved}")


def _write_pub_header(pub_bytes: bytes, out_path: Path) -> None:
    if len(pub_bytes) != 32:
        raise SystemExit(f"ERROR: expected 32-byte Ed25519 public key, got {len(pub_bytes)}")
    lines = []
    for i in range(0, 32, 8):
        chunk = ", ".join(f"0x{b:02X}" for b in pub_bytes[i : i + 8])
        lines.append(f"    {chunk}")
    body = ", \\\n".join(lines)
    content = (
        "#pragma once\n"
        "/* Generated offline by tools/sign_cfg.py — public key only. */\n"
        "#define DVOS_TRUSTED_PUBKEY_BYTES { \\\n"
        f"{body} \\\n"
        "}\n"
    )
    out_path.write_text(content, encoding="utf-8")


def cmd_keygen(args: argparse.Namespace) -> None:
    priv_path = Path(args.priv)
    pub_header = Path(args.pub_header)
    _reject_inside_repo(priv_path, "private key")

    priv = Ed25519PrivateKey.generate()
    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    priv_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(priv_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(priv_pem)

    pub_bytes = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    pub_header.parent.mkdir(parents=True, exist_ok=True)
    _write_pub_header(pub_bytes, pub_header)
    print(f"Generated Ed25519 private key (0600): {priv_path}")
    print(f"Generated public key header:          {pub_header}")


def cmd_sign(args: argparse.Namespace) -> None:
    priv_path = Path(args.priv)
    cfg_path = Path(args.cfg)
    sig_path = Path(args.out)

    priv = serialization.load_pem_private_key(priv_path.read_bytes(), password=None)
    if not isinstance(priv, Ed25519PrivateKey):
        raise SystemExit("ERROR: key is not an Ed25519 private key")

    cfg_bytes = cfg_path.read_bytes()
    sig = priv.sign(cfg_bytes)
    if len(sig) != 64:
        raise SystemExit(f"ERROR: expected 64-byte signature, got {len(sig)}")

    sig_path.parent.mkdir(parents=True, exist_ok=True)
    sig_path.write_bytes(sig)
    print(f"Signed {len(cfg_bytes)} bytes -> {sig_path} (64 bytes)")


def cmd_verify(args: argparse.Namespace) -> None:
    pub_raw = bytes.fromhex(args.pub_hex) if args.pub_hex else _load_pub_header(Path(args.pub_header))
    pub = Ed25519PublicKey.from_public_bytes(pub_raw)
    cfg_bytes = Path(args.cfg).read_bytes()
    sig_bytes = Path(args.sig).read_bytes()
    if len(sig_bytes) != 64:
        raise SystemExit(f"ERROR: expected 64-byte signature, got {len(sig_bytes)}")
    try:
        pub.verify(sig_bytes, cfg_bytes)
    except InvalidSignature:
        raise SystemExit("VERIFY FAILED: invalid Ed25519 signature")
    print("VERIFY OK")


def _load_pub_header(path: Path) -> bytes:
    import re
    text = path.read_text(encoding="utf-8")
    vals = re.findall(r"0x([0-9a-fA-F]{2})", text)
    if len(vals) != 32:
        raise SystemExit(f"ERROR: expected 32 hex bytes in {path}, found {len(vals)}")
    return bytes(int(v, 16) for v in vals)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_kg = sub.add_parser("keygen", help="Generate offline Ed25519 keypair + C public-key header")
    p_kg.add_argument("--priv", required=True, help="Output PEM private key path (must be outside repo)")
    p_kg.add_argument("--pub-header", required=True, help="Output C header path for 32-byte public key")
    p_kg.set_defaults(func=cmd_keygen)

    p_sg = sub.add_parser("sign", help="Sign exact raw bytes of dvos.cfg -> 64-byte signature")
    p_sg.add_argument("--priv", required=True, help="Ed25519 PEM private key path")
    p_sg.add_argument("--cfg", required=True, help="Path to dvos.cfg")
    p_sg.add_argument("--out", required=True, help="Output path for 64-byte dvos.cfg.sig")
    p_sg.set_defaults(func=cmd_sign)

    p_vf = sub.add_parser("verify", help="Verify 64-byte signature over dvos.cfg")
    g = p_vf.add_mutually_exclusive_group(required=True)
    g.add_argument("--pub-header", help="Public key C header")
    g.add_argument("--pub-hex", help="64-hex-char raw public key")
    p_vf.add_argument("--cfg", required=True, help="Path to dvos.cfg")
    p_vf.add_argument("--sig", required=True, help="Path to 64-byte dvos.cfg.sig")
    p_vf.set_defaults(func=cmd_verify)

    args = ap.parse_args()
    args.func(args)
    return 0


if __name__ == "__main__":
    sys.exit(main())
