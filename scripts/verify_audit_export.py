#!/usr/bin/env python3
"""Verify a KI Self-Secure audit export without the gateway or its database (ADR-009).

    python3 scripts/verify_audit_export.py export.jsonl --public-key audit-signing.pub.pem
    python3 scripts/verify_audit_export.py export.jsonl --key-id ed25519:<64 hex digits> --previous last-week.jsonl

Checks, for every line of `java -jar app.jar audit export`:
  * seq runs 1, 2, 3, ... without gaps,
  * prevHash is the entryHash of the line before (32 zero bytes for the first),
  * entryHash == SHA-256(prevHash || canonical), and "entry" is the same JSON as the canonical bytes,
  * every CHECKPOINT entry signs exactly the entry before it with a trusted Ed25519 key,
  * the head line matches the last entry and carries a valid signed kss-audit-export/v1 statement,
  * after a start with a signing key (CONFIG_LOADED with auditKeyId) no more than twice
    --checkpoint-every entries go without a valid checkpoint (otherwise later checkpoints were deleted),
  * with --previous or --expect-head: the export still contains an older, saved head at the same seq
    with the same hash. Only this catches a rollback to an older checkpoint followed by a rewrite,
    so keep each export outside the server and pass the last one next time.

The trusted key comes from --public-key or --key-id, never from the file alone: the export carries its
public key for convenience, but anyone who rewrites the file could put their own key there.

Only the Python standard library is used. Ed25519 verification follows the reference code of
RFC 8032, section 6; it is slow (a few milliseconds per signature) but needs no third-party package.
Exit code 0 = valid, 1 = invalid, 2 = usage error.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys

# --- Ed25519 verification (RFC 8032, section 6) -------------------------------------------------

_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, _P - 2, _P) % _P
_SQRT_M1 = pow(2, (_P - 1) // 4, _P)


def _add(a, b):
    x1, y1, z1, t1 = a
    x2, y2, z2, t2 = b
    A = (y1 - x1) * (y2 - x2) % _P
    B = (y1 + x1) * (y2 + x2) % _P
    C = t1 * 2 * _D * t2 % _P
    Dd = z1 * 2 * z2 % _P
    E, F, G, H = B - A, Dd - C, Dd + C, B + A
    return (E * F % _P, G * H % _P, F * G % _P, E * H % _P)


def _mul(s, p):
    q = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            q = _add(q, p)
        p = _add(p, p)
        s >>= 1
    return q


def _equal(a, b):
    x1, y1, z1, _ = a
    x2, y2, z2, _ = b
    return (x1 * z2 - x2 * z1) % _P == 0 and (y1 * z2 - y2 * z1) % _P == 0


def _recover_x(y, sign):
    if y >= _P:
        return None
    x2 = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P)
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P != 0:
        x = x * _SQRT_M1 % _P
    if (x * x - x2) % _P != 0:
        return None
    if (x & 1) != sign:
        x = _P - x
    return x


_GY = 4 * pow(5, _P - 2, _P) % _P
_GX = _recover_x(_GY, 0)
_G = (_GX, _GY, 1, _GX * _GY % _P)


def _decompress(s: bytes):
    if len(s) != 32:
        return None
    y = int.from_bytes(s, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, x * y % _P)


def ed25519_verify(public: bytes, msg: bytes, signature: bytes) -> bool:
    if len(public) != 32 or len(signature) != 64:
        return False
    a = _decompress(public)
    r = _decompress(signature[:32])
    if a is None or r is None:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= _L:
        return False
    h = int.from_bytes(hashlib.sha512(signature[:32] + public + msg).digest(), "little") % _L
    return _equal(_mul(s, _G), _add(r, _mul(h, a)))


# --- keys and statements ------------------------------------------------------------------------

_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")


def load_public_key_pem(path: str) -> bytes:
    with open(path, encoding="ascii") as f:
        text = f.read()
    body = text.split("-----BEGIN PUBLIC KEY-----")[1].split("-----END PUBLIC KEY-----")[0]
    der = base64.b64decode("".join(body.split()))
    if len(der) != 44 or not der.startswith(_SPKI_PREFIX):
        raise ValueError(f"{path} is not an Ed25519 public key")
    return der[len(_SPKI_PREFIX):]


def key_id(raw: bytes) -> str:
    """Full SHA-256 fingerprint: it is the trust anchor, so it is not shortened."""
    return "ed25519:" + hashlib.sha256(raw).hexdigest()


def canonical_statement(statement: dict) -> bytes:
    """RFC 8785 for the statements: ASCII keys and values, strings and integers only."""
    for k, v in statement.items():
        if not (isinstance(v, str) or (isinstance(v, int) and not isinstance(v, bool))):
            raise ValueError(f"unexpected value for {k!r} in signed statement")
        if isinstance(v, int) and abs(v) > 2**53:
            raise ValueError(f"{k!r} is out of the exact integer range")
    data = json.dumps(statement, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    if not data.isascii() or "\\" in data:
        raise ValueError("signed statement must be plain ASCII")
    return data.encode("ascii")


def _reject_duplicates(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate key {k!r}")
        out[k] = v
    return out


def _loads(text):
    return json.loads(text, object_pairs_hook=_reject_duplicates)


# --- verification ---------------------------------------------------------------------------------

def verify(lines: list[str], trusted: dict[str, bytes], expect_key_id: str | None,
           checkpoint_every: int = 100, expect_heads: list[tuple[int, str]] | None = None,
           warnings: list[str] | None = None) -> tuple[list[str], dict]:
    """Returns (errors, summary). `trusted` maps key id -> raw public key.

    `expect_heads` are (seq, entryHash) pairs from older exports that must still be in this one.
    """
    errors: list[str] = []
    warnings = warnings if warnings is not None else []
    hashes: dict[int, str] = {}
    keyed_region = False
    keyed_unsigned = 0
    run = 0
    run_start = 1

    def end_run():
        if keyed_unsigned > 2 * checkpoint_every:
            errors.append(f"seq {run_start} to {run_start + run - 1}: {run} entries without a signed checkpoint "
                          f"after a start with a signing key (expected one at least every {checkpoint_every}); "
                          "later checkpoints may have been deleted")
        elif run > checkpoint_every:
            warnings.append(f"seq {run_start} to {run_start + run - 1}: {run} entries without a signed checkpoint")

    prev = bytes(32)
    expected_seq = 1
    checkpoints = 0
    signed_through = 0
    entries = 0
    rows = [ln for ln in lines if ln.strip()]
    if not rows:
        return ["file is empty"], {}
    try:
        head_line = _loads(rows[-1])
    except ValueError as e:
        return [f"head line is not JSON: {e}"], {}
    if "head" not in head_line:
        return ["last line is not a head line (truncated export?)"], {}

    for n, raw in enumerate(rows[:-1], start=1):
        where = f"line {n}"
        try:
            row = _loads(raw)
            seq = row["seq"]
            canonical = base64.b64decode(row["canonicalBase64"], validate=True)
            prev_hash = bytes.fromhex(row["prevHash"])
            entry_hash = bytes.fromhex(row["entryHash"])
            entry = _loads(canonical.decode("utf-8"))
        except (ValueError, KeyError, TypeError) as e:
            errors.append(f"{where}: unreadable ({e})")
            continue
        where = f"seq {seq}"
        entries += 1
        if seq != expected_seq:
            errors.append(f"{where}: gap, expected seq {expected_seq}")
        expected_seq = seq + 1
        if prev_hash != prev:
            errors.append(f"{where}: prevHash does not match the previous entryHash (chain broken)")
        if hashlib.sha256(prev_hash + canonical).digest() != entry_hash:
            errors.append(f"{where}: entryHash != SHA-256(prevHash || canonical)")
        if entry != row.get("entry"):
            errors.append(f"{where}: 'entry' differs from the hashed canonical bytes")
        if entry.get("seq") != seq:
            errors.append(f"{where}: seq inside the hashed entry is {entry.get('seq')}")
        hashes[seq] = entry_hash.hex()
        if entry.get("kind") == "CONFIG_LOADED":
            keyed_region = bool((entry.get("detail") or {}).get("auditKeyId"))
        if entry.get("kind") != "CHECKPOINT":
            run += 1
            if keyed_region:
                keyed_unsigned += 1
        if entry.get("kind") == "CHECKPOINT":
            detail = entry.get("detail") or {}
            st = detail.get("statement") or {}
            ok = _check_signed(where + ": checkpoint", st, detail.get("signature"), trusted, errors)
            if ok and st.get("type") != "kss-audit-checkpoint/v1":
                errors.append(f"{where}: checkpoint has type {st.get('type')!r}")
                ok = False
            if ok and (st.get("seq") != seq - 1 or st.get("entryHash") != prev_hash.hex()):
                errors.append(f"{where}: checkpoint does not sign the entry before it")
                ok = False
            if ok:
                checkpoints += 1
                signed_through = seq - 1
                end_run()
                run, keyed_unsigned, run_start = 0, 0, seq + 1
        prev = entry_hash
    end_run()
    for old_seq, old_hash in expect_heads or []:
        if old_seq not in hashes:
            errors.append(f"an earlier export ended at seq {old_seq}, but this export stops before it "
                          "(log truncated or rolled back)")
        elif hashes[old_seq] != old_hash:
            errors.append(f"seq {old_seq} has a different hash than in an earlier export "
                          "(log rolled back and rewritten)")

    head = head_line["head"]
    last_seq = expected_seq - 1
    if head.get("seq") != last_seq or head.get("entryHash") != prev.hex():
        errors.append("head line does not match the last entry (lines missing or added)")
    signed = head_line.get("signed")
    head_signed = False
    if signed is None:
        errors.append("export is not signed (no 'signed' block in the head line)")
    else:
        st = signed.get("statement") or {}
        if expect_key_id and st.get("keyId") != expect_key_id:
            errors.append(f"export is signed by {st.get('keyId')}, expected {expect_key_id}")
        elif _check_signed("head", st, signed.get("signature"), trusted, errors):
            if st.get("type") != "kss-audit-export/v1":
                errors.append(f"head: statement has type {st.get('type')!r}")
            elif (st.get("seq") != head.get("seq") or st.get("entryHash") != head.get("entryHash")
                  or st.get("entries") != entries or st.get("exportedAt") != head.get("exportedAt")):
                errors.append("head: signed statement does not match the head line and the number of entries")
            else:
                head_signed = True
    return errors, {
        "entries": entries,
        "headSeq": last_seq,
        "headHash": prev.hex(),
        "checkpoints": checkpoints,
        "signedThroughCheckpoint": signed_through,
        "headSigned": head_signed,
        "exportedAt": head.get("exportedAt"),
    }


def _check_signed(where, statement, signature_b64, trusted, errors) -> bool:
    try:
        msg = canonical_statement(statement)
        sig = base64.b64decode(signature_b64 or "", validate=True)
    except (ValueError, TypeError) as e:
        errors.append(f"{where}: malformed signed statement ({e})")
        return False
    kid = statement.get("keyId")
    key = trusted.get(kid)
    if key is None:
        errors.append(f"{where}: signed by untrusted key {kid}")
        return False
    if not ed25519_verify(key, msg, sig):
        errors.append(f"{where}: invalid Ed25519 signature")
        return False
    return True


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("export", help="file written by 'audit export' (JSON Lines)")
    ap.add_argument("--public-key", action="append", default=[], metavar="PEM",
                    help="trusted Ed25519 public key (PEM); repeat for rotated keys")
    ap.add_argument("--key-id", metavar="ID",
                    help="trust the key embedded in the export only if it has this id (ed25519:...)")
    ap.add_argument("--previous", action="append", default=[], metavar="JSONL",
                    help="an older export of the same log; its head must still be in this one")
    ap.add_argument("--expect-head", action="append", default=[], metavar="SEQ:HASH",
                    help="a saved head (seq and entryHash) that must still be in this export")
    ap.add_argument("--checkpoint-every", type=int, default=100, metavar="N",
                    help="the gateway's kss.audit.checkpoint-every (default 100)")
    ap.add_argument("--json", action="store_true", help="print the summary as JSON")
    args = ap.parse_args(argv)

    if not args.public_key and not args.key_id:
        ap.error("give --public-key or --key-id: the key inside the export alone proves nothing")
    expect_heads: list[tuple[int, str]] = []
    try:
        for item in args.expect_head:
            seq_text, hash_text = item.split(":", 1)
            if len(hash_text) != 64 or int(hash_text, 16) < 0:
                raise ValueError("hash must be 64 hex digits")
            expect_heads.append((int(seq_text), hash_text.lower()))
        for path in args.previous:
            with open(path, encoding="utf-8") as f:
                rows = [ln for ln in f.read().split("\n") if ln.strip()]
            head = _loads(rows[-1])["head"]
            expect_heads.append((int(head["seq"]), str(head["entryHash"]).lower()))
    except (OSError, ValueError, KeyError, IndexError) as e:
        print(f"cannot use --previous/--expect-head: {e}", file=sys.stderr)
        return 2
    if args.key_id and not (args.key_id.startswith("ed25519:") and len(args.key_id) == 8 + 64):
        ap.error("--key-id must be the full fingerprint: ed25519: followed by 64 hex digits")
    trusted: dict[str, bytes] = {}
    for path in args.public_key:
        try:
            raw = load_public_key_pem(path)
        except (OSError, ValueError, IndexError) as e:
            print(f"cannot read public key {path}: {e}", file=sys.stderr)
            return 2
        trusted[key_id(raw)] = raw
    try:
        with open(args.export, encoding="utf-8") as f:
            lines = f.read().split("\n")
    except OSError as e:
        print(f"cannot read {args.export}: {e}", file=sys.stderr)
        return 2
    if args.key_id:
        try:
            embedded = base64.b64decode(_loads([ln for ln in lines if ln.strip()][-1])["signed"]["publicKey"])
        except (ValueError, KeyError, IndexError, TypeError):
            embedded = b""
        if key_id(embedded) == args.key_id:
            trusted[args.key_id] = embedded
    warnings: list[str] = []
    errors, summary = verify(lines, trusted, args.key_id, args.checkpoint_every, expect_heads, warnings)
    for e in errors:
        print("ERROR", e)
    for w in warnings:
        print("WARN ", w)
    if summary and not expect_heads:
        print("NOTE  without --previous or --expect-head a rollback to an older checkpoint cannot be detected")
    if args.json:
        print(json.dumps({"ok": not errors, **summary, "errors": errors}, indent=2))
    elif summary:
        print(f"{'OK' if not errors else 'FAILED'}: {summary['entries']} entries, head seq {summary['headSeq']}, "
              f"head hash {summary['headHash']}")
        print(f"signed: {summary['checkpoints']} checkpoints, export head signed: {summary['headSigned']}, "
              f"keys {', '.join(sorted(trusted)) or '-'}")
    return 0 if not errors else 1


if __name__ == "__main__":
    sys.exit(main())
