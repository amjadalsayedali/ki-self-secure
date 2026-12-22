"""Tests for verify_audit_export.py.

    python3 -I -m unittest discover -s scripts -p 'test_*.py'

The cross-language cases read the export that AuditSigningTest writes to
gateway/target/audit-signing-sample/ (run `mvn -pl gateway test` first); they are skipped without it,
except in CI where KSS_REQUIRE_SAMPLE=1 turns the skip into a failure.
"""
import base64
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import verify_audit_export as v  # noqa: E402

SAMPLE = Path(__file__).resolve().parent.parent / "gateway" / "target" / "audit-signing-sample"


class Ed25519Vectors(unittest.TestCase):
    """RFC 8032, section 7.1, tests 1 and 2."""

    def test_empty_message(self):
        pk = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        sig = bytes.fromhex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
                            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
        self.assertTrue(v.ed25519_verify(pk, b"", sig))
        self.assertFalse(v.ed25519_verify(pk, b"x", sig))

    def test_one_byte(self):
        pk = bytes.fromhex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
        sig = bytes.fromhex("92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
                            "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00")
        self.assertTrue(v.ed25519_verify(pk, bytes([0x72]), sig))
        bad = bytearray(sig)
        bad[10] ^= 1
        self.assertFalse(v.ed25519_verify(pk, bytes([0x72]), bytes(bad)))


@unittest.skipIf(shutil.which("openssl") is None, "openssl not installed")
class OpenSslKeys(unittest.TestCase):
    """Keys made the documented way (openssl genpkey) load, and openssl signatures verify."""

    def test_openssl_key_and_signature(self):
        with tempfile.TemporaryDirectory() as d:
            priv, pub, msg, sig = (os.path.join(d, n) for n in ("k.pem", "k.pub.pem", "m", "s"))
            subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", priv], check=True)
            subprocess.run(["openssl", "pkey", "-in", priv, "-pubout", "-out", pub], check=True)
            statement = {"type": "kss-audit-checkpoint/v1", "seq": 3, "entryHash": "00" * 32, "keyId": "x"}
            Path(msg).write_bytes(v.canonical_statement(statement))
            subprocess.run(["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", priv, "-in", msg, "-out", sig],
                           check=True)
            raw = v.load_public_key_pem(pub)
            self.assertTrue(v.ed25519_verify(raw, Path(msg).read_bytes(), Path(sig).read_bytes()))
            self.assertTrue(v.key_id(raw).startswith("ed25519:"))


@unittest.skipUnless(SAMPLE.joinpath("export.jsonl").exists() or os.environ.get("KSS_REQUIRE_SAMPLE") == "1",
                     "no sample export; run mvn -pl gateway test first")
class JavaExport(unittest.TestCase):
    """Java signs (AuditSigningTest), Python verifies."""

    def setUp(self):
        self.lines = SAMPLE.joinpath("export.jsonl").read_text(encoding="utf-8").split("\n")
        raw = v.load_public_key_pem(str(SAMPLE / "audit-signing.pub.pem"))
        self.kid = v.key_id(raw)
        self.trusted = {self.kid: raw}

    def check(self, lines):
        return v.verify(lines, self.trusted, None)

    def rows(self):
        return [json.loads(x) for x in self.lines if x.strip()]

    @staticmethod
    def first_decision(rows):
        return next(i for i, r in enumerate(rows) if r.get("entry", {}).get("kind") == "DECISION")

    def dump(self, rows):
        return [json.dumps(r, ensure_ascii=False) for r in rows]

    def test_valid(self):
        errors, summary = self.check(self.lines)
        self.assertEqual(errors, [])
        self.assertTrue(summary["headSigned"])
        self.assertGreaterEqual(summary["checkpoints"], 1)

    def test_cli_with_public_key_and_key_id(self):
        export = str(SAMPLE / "export.jsonl")
        self.assertEqual(v.main([export, "--public-key", str(SAMPLE / "audit-signing.pub.pem")]), 0)
        self.assertEqual(v.main([export, "--key-id", self.kid]), 0)
        self.assertEqual(v.main([export, "--key-id", "ed25519:" + "0" * 64]), 1)
        with self.assertRaises(SystemExit):  # a short id is no trust anchor (review of PR 21, W1)
            v.main([export, "--key-id", self.kid[:24]])
        self.assertEqual(v.main([export, "--key-id", self.kid, "--previous", export]), 0)

    def test_changed_entry(self):
        rows = self.rows()
        e = rows[self.first_decision(rows)]
        c = base64.b64decode(e["canonicalBase64"]).replace(b"crm-read", b"crm-reaX")
        e["canonicalBase64"] = base64.b64encode(c).decode()
        errors, _ = self.check(self.dump(rows))
        self.assertTrue(any("entryHash != SHA-256" in x for x in errors), errors)

    def test_rechained_without_key(self):
        """Attacker edits an entry and recomputes all hashes and the head, but cannot re-sign."""
        import hashlib
        rows = self.rows()
        target = self.first_decision(rows)
        prev = bytes.fromhex(rows[0]["prevHash"])
        for i, r in enumerate(rows[:-1]):
            c = base64.b64decode(r["canonicalBase64"])
            if i == target:
                c = c.replace(b"crm-read", b"crm-reaX")
                r["entry"] = json.loads(c)
                r["canonicalBase64"] = base64.b64encode(c).decode()
            r["prevHash"] = prev.hex()
            prev = hashlib.sha256(prev + c).digest()
            r["entryHash"] = prev.hex()
        rows[-1]["head"]["entryHash"] = prev.hex()
        errors, _ = self.check(self.dump(rows))
        self.assertTrue(any("checkpoint does not sign the entry before it" in x for x in errors), errors)
        self.assertTrue(any("signed statement does not match" in x for x in errors), errors)

    def test_truncated(self):
        rows = self.rows()
        errors, _ = self.check(self.dump(rows[:-2] + rows[-1:]))
        self.assertTrue(any("head line does not match" in x for x in errors), errors)
        errors, _ = self.check(self.dump(rows[:-1]))
        self.assertTrue(any("not a head line" in x for x in errors), errors)

    def test_rollback_against_an_earlier_head(self):
        """The rollback from the review of PR 21: only a saved earlier head can reveal it."""
        rows = self.rows()
        head_seq = rows[-1]["head"]["seq"]
        head_hash = rows[-1]["head"]["entryHash"]
        errors, _ = v.verify(self.lines, self.trusted, None, 3, [(head_seq, head_hash)])
        self.assertEqual(errors, [])
        errors, _ = v.verify(self.lines, self.trusted, None, 3, [(head_seq + 5, "ab" * 32)])
        self.assertTrue(any("stops before it" in x for x in errors), errors)
        errors, _ = v.verify(self.lines, self.trusted, None, 3, [(2, "ab" * 32)])
        self.assertTrue(any("different hash than in an earlier export" in x for x in errors), errors)

    def test_deleted_checkpoints_after_a_keyed_start(self):
        """Attacker drops every checkpoint after the start checkpoint and re-chains the rest."""
        import hashlib
        rows = self.rows()
        entries, head = rows[:-1], rows[-1]
        first_cp = next(i for i, r in enumerate(entries) if r["entry"]["kind"] == "CHECKPOINT")
        kept = entries[:first_cp + 1] + [r for r in entries[first_cp + 1:] if r["entry"]["kind"] != "CHECKPOINT"]
        prev = bytes.fromhex(kept[first_cp]["entryHash"])
        for n, r in enumerate(kept[first_cp + 1:], start=first_cp + 2):
            e = dict(r["entry"], seq=n)
            c = json.dumps(e, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
            r.update(seq=n, entry=e, canonicalBase64=base64.b64encode(c).decode(), prevHash=prev.hex())
            prev = hashlib.sha256(prev + c).digest()
            r["entryHash"] = prev.hex()
        head["head"].update(seq=len(kept), entryHash=prev.hex())
        errors, _ = v.verify(self.dump(kept + [head]), self.trusted, None, 3)
        self.assertTrue(any("after a start with a signing key" in x for x in errors), errors)

    def test_unsigned_or_foreign_key(self):
        rows = self.rows()
        del rows[-1]["signed"]
        errors, _ = self.check(self.dump(rows))
        self.assertTrue(any("not signed" in x for x in errors), errors)
        errors, _ = v.verify(self.lines, {}, None)
        self.assertTrue(any("untrusted key" in x for x in errors), errors)


if __name__ == "__main__":
    unittest.main()
