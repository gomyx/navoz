#!/usr/bin/env python3
"""navoz: create and verify HS256/384/512 JSON Web Tokens."""
import argparse
import base64
import hashlib
import hmac
import json
import os
import re
import sys
import time

ALGS = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}
UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400}


class TokenError(Exception):
    pass


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def unb64(text):
    if not re.fullmatch(r"[A-Za-z0-9_-]*", text):
        raise TokenError("malformed token")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def sign(claims, key, alg="HS256"):
    head = {"alg": alg, "typ": "JWT"}
    body = ".".join(b64(json.dumps(p, separators=(",", ":")).encode()) for p in (head, claims))
    return f"{body}.{b64(hmac.new(key, body.encode(), ALGS[alg]).digest())}"


def verify(token, key, alg="HS256", audience=None, leeway=0, now=None):
    now = time.time() if now is None else now
    parts = token.split(".")
    if len(parts) != 3:
        raise TokenError("malformed token")
    try:
        head, claims = (json.loads(unb64(p)) for p in parts[:2])
        signature = unb64(parts[2])
    except (ValueError, UnicodeDecodeError):
        raise TokenError("malformed token") from None
    if not isinstance(head, dict) or not isinstance(claims, dict):
        raise TokenError("malformed token")
    if head.get("alg") != alg:
        raise TokenError(f"algorithm is {head.get('alg')!r}, expected {alg}")
    expected = hmac.new(key, f"{parts[0]}.{parts[1]}".encode(), ALGS[alg]).digest()
    if not hmac.compare_digest(expected, signature):
        raise TokenError("bad signature")
    for name in ("exp", "nbf"):
        if name in claims and not isinstance(claims[name], (int, float)):
            raise TokenError(f"{name} is not a number")
    if "exp" in claims and now >= claims["exp"] + leeway:
        raise TokenError("token expired")
    if "nbf" in claims and now < claims["nbf"] - leeway:
        raise TokenError("token not yet valid")
    if audience is not None:
        aud = claims.get("aud")
        if audience not in (aud if isinstance(aud, list) else [aud]):
            raise TokenError("wrong audience")
    elif "aud" in claims:
        raise TokenError("token has an audience; pass --aud")
    return claims


def duration(text):
    m = re.fullmatch(r"(\d+)([smhd])", text)
    if not m:
        raise argparse.ArgumentTypeError("use a number plus s, m, h or d")
    return int(m[1]) * UNITS[m[2]]


def main():
    ap = argparse.ArgumentParser(prog="logintoken.py", description="Sign and verify login tokens (JWT, HMAC).")
    ap.add_argument("command", choices=["sign", "verify"])
    ap.add_argument("token", nargs="?", help="token to verify, or - for stdin")
    ap.add_argument("--claims", default="{}", help="JSON object to sign")
    ap.add_argument("--sub")
    ap.add_argument("--aud")
    ap.add_argument("--ttl", type=duration, default=3600)
    ap.add_argument("--leeway", type=int, default=0)
    ap.add_argument("--alg", choices=ALGS, default="HS256")
    ap.add_argument("--key-env", default="TOKEN_SECRET")
    args = ap.parse_args()
    key = os.environ.get(args.key_env, "").encode()
    need = ALGS[args.alg]().digest_size
    if len(key) < need:
        sys.exit(f"error: ${args.key_env} must hold at least {need} bytes for {args.alg}")
    try:
        if args.command == "sign":
            claims = json.loads(args.claims)
            if not isinstance(claims, dict):
                raise TokenError("--claims must be a JSON object")
            now = int(time.time())
            claims.update(iat=now, exp=now + args.ttl)
            claims.update({k: v for k, v in (("sub", args.sub), ("aud", args.aud)) if v})
            print(sign(claims, key, args.alg))
        else:
            if not args.token:
                ap.error("verify needs a token")
            token = sys.stdin.read().strip() if args.token == "-" else args.token
            print(json.dumps(verify(token, key, args.alg, args.aud, args.leeway), sort_keys=True))
    except json.JSONDecodeError as exc:
        sys.exit(f"error: --claims is not valid JSON: {exc}")
    except TokenError as exc:
        sys.exit(f"rejected: {exc}")


if __name__ == "__main__":
    main()
