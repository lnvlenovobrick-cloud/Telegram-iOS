#!/usr/bin/env python3
"""Point a Telegram-iOS checkout at your own MTProto server (gramsrv).

Patches two places, verified against Telegram-iOS master 4334a025 (2026-11-30):
  submodules/TelegramCore/Sources/Network/Network.swift
      production seedAddressList and the port of the seed addresses
  submodules/MtProtoKit/Sources/MTDatacenterAuthMessageService.m
      productionPublicKeys (the RSA key the client trusts)
  Telegram/BUILD
      adds NSLocalNetworkUsageDescription to the app Info.plist (LAN servers)

Every pattern must match exactly once, otherwise nothing is written.
"""
import argparse
import base64
import ipaddress
import re
import sys
from pathlib import Path

NETWORK_SWIFT = Path("submodules/TelegramCore/Sources/Network/Network.swift")
AUTH_SERVICE_M = Path("submodules/MtProtoKit/Sources/MTDatacenterAuthMessageService.m")
APP_BUILD = Path("Telegram/BUILD")

SEED_RE = re.compile(r"(\} else \{\s*seedAddressList = \[)(.*?)(\n[ \t]*\])", re.S)
PORT_RE = re.compile(r"(MTDatacenterAddress\(ip: \$0, port: )443(, preferForMedia: false)")
KEYS_RE = re.compile(r"(productionPublicKeys = @\[)(.*?)(\];)", re.S)
CAMERA_KEY_RE = re.compile(r"(\n([ \t]*)<key>NSCameraUsageDescription</key>)")
LOCAL_NET_KEY = "NSLocalNetworkUsageDescription"
PEM_RE = re.compile(
    r"-----BEGIN RSA PUBLIC KEY-----\s*([A-Za-z0-9+/=\s]+?)\s*-----END RSA PUBLIC KEY-----"
)


class PatchError(Exception):
    pass


def _der_len(buf: bytes, i: int) -> tuple[int, int]:
    first = buf[i]
    i += 1
    if first < 0x80:
        return first, i
    n = first & 0x7F
    if n == 0 or n > 4 or i + n > len(buf):
        raise PatchError("bad DER length")
    return int.from_bytes(buf[i : i + n], "big"), i + n


def _der_int(buf: bytes, i: int) -> tuple[int, int]:
    if i >= len(buf) or buf[i] != 0x02:
        raise PatchError("expected DER INTEGER")
    ln, i = _der_len(buf, i + 1)
    if i + ln > len(buf):
        raise PatchError("truncated DER INTEGER")
    return int.from_bytes(buf[i : i + ln], "big"), i + ln


def parse_pkcs1_public_key(pem: str) -> tuple[str, int, int]:
    """Return (normalized base64 body, modulus bits, exponent) of a PKCS#1 RSA public key."""
    m = PEM_RE.search(pem)
    if not m:
        raise PatchError('key must be a PKCS#1 "BEGIN RSA PUBLIC KEY" block (rsa_public_key_pem from /owpengram/server-info)')
    b64 = "".join(m.group(1).split())
    try:
        der = base64.b64decode(b64, validate=True)
    except ValueError as e:
        raise PatchError(f"key base64: {e}") from None
    if not der or der[0] != 0x30:
        raise PatchError("key is not a DER SEQUENCE")
    seq_len, i = _der_len(der, 1)
    if i + seq_len != len(der):
        raise PatchError("key DER has trailing or missing bytes")
    n, i = _der_int(der, i)
    e, i = _der_int(der, i)
    if i != len(der):
        raise PatchError("key DER has extra fields (private key?)")
    if n.bit_length() < 2048 or e < 3:
        raise PatchError(f"implausible RSA key: {n.bit_length()} bits, e={e}")
    return b64, n.bit_length(), e


def objc_key_literal(b64: str, indent: str = "            ") -> str:
    lines = [b64[i : i + 64] for i in range(0, len(b64), 64)]
    parts = [f'{indent}[[MTDatacenterAuthPublicKey alloc] initWithPublicKey:@"-----BEGIN RSA PUBLIC KEY-----\\n"']
    parts += [f'{indent} "{line}\\n"' for line in lines]
    parts.append(f'{indent} "-----END RSA PUBLIC KEY-----"]')
    return "\n".join(parts)


def sub_once(pattern: re.Pattern, repl, text: str, what: str) -> str:
    matches = pattern.findall(text)
    if len(matches) != 1:
        raise PatchError(f"{what}: expected 1 match, found {len(matches)}; upstream changed, re-check the file")
    return pattern.sub(repl, text, count=1)


def patch_network(text: str, host: str, port: int) -> str:
    entries = ",\n".join(f'                    {dc}: ["{host}"]' for dc in range(1, 6))
    text = sub_once(SEED_RE, lambda m: m.group(1) + "\n" + entries + m.group(3), text, "seedAddressList")
    return sub_once(PORT_RE, lambda m: f"{m.group(1)}{port}{m.group(2)}", text, "seed port")


def patch_keys(text: str, b64: str) -> str:
    return sub_once(KEYS_RE, lambda m: m.group(1) + "\n" + objc_key_literal(b64) + "\n        " + m.group(3), text, "productionPublicKeys")


def patch_app_plist(text: str) -> str:
    """Add the iOS Local Network prompt text: needed when the server is a LAN address."""
    if LOCAL_NET_KEY in text:
        return text
    def repl(m):
        indent = m.group(2)
        return (f"\n{indent}<key>{LOCAL_NET_KEY}</key>"
                f"\n{indent}<string>Connects to your own server on the local network.</string>" + m.group(1))
    return sub_once(CAMERA_KEY_RE, repl, text, "app Info.plist (NSCameraUsageDescription anchor)")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", type=Path, default=Path("."))
    ap.add_argument("--host", required=True, help="server IPv4/IPv6 literal (TELESRV_ADVERTISE_IP)")
    ap.add_argument("--port", type=int, default=2398)
    ap.add_argument("--rsa-pem", type=Path, required=True)
    args = ap.parse_args()

    try:
        host = str(ipaddress.ip_address(args.host.strip()))
    except ValueError:
        print("error: --host must be an IP address, not a hostname", file=sys.stderr)
        return 1
    if not 1 <= args.port <= 65535:
        print("error: --port out of range", file=sys.stderr)
        return 1

    try:
        b64, bits, e = parse_pkcs1_public_key(args.rsa_pem.read_text(encoding="utf-8"))
        net_path, key_path = args.repo / NETWORK_SWIFT, args.repo / AUTH_SERVICE_M
        net_new = patch_network(net_path.read_text(encoding="utf-8"), host, args.port)
        key_new = patch_keys(key_path.read_text(encoding="utf-8"), b64)
        build_path = args.repo / APP_BUILD
        build_new = patch_app_plist(build_path.read_text(encoding="utf-8"))
    except (OSError, PatchError) as err:
        print(f"error: {err}", file=sys.stderr)
        return 1

    net_path.write_text(net_new, encoding="utf-8")
    key_path.write_text(key_new, encoding="utf-8")
    build_path.write_text(build_new, encoding="utf-8")
    print(f"patched: DC1-5 -> {host}:{args.port}, RSA {bits}-bit e={e}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
