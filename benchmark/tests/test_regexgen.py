"""Checks the complement regexes used to translate KI Self-Secure rules into Pipelock block rules.

Run: python3 -I -m unittest discover -s benchmark/tests
"""

import random
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from kssbench import regexgen as g  # noqa: E402

RNG = random.Random(20261219)


def compile_rx(rx: str) -> re.Pattern:
    return re.compile(g.to_python(rx))


def fuzz(alphabet: str, seeds: list[str], n: int = 4000) -> list[str]:
    """Random strings plus small mutations of the seeds, so the interesting borders get hit."""
    out = list(seeds)
    for _ in range(n):
        if seeds and RNG.random() < 0.7:
            s = list(RNG.choice(seeds))
            for _ in range(RNG.randint(1, 3)):
                op = RNG.random()
                pos = RNG.randint(0, len(s))
                if op < 0.4 and s:
                    s[min(pos, len(s) - 1)] = RNG.choice(alphabet)
                elif op < 0.7:
                    s.insert(pos, RNG.choice(alphabet))
                elif s:
                    del s[min(pos, len(s) - 1)]
            out.append("".join(s))
        else:
            out.append("".join(RNG.choice(alphabet) for _ in range(RNG.randint(0, 24))))
    return out


# --- reference: KI Self-Secure's UrlAllowlist (gateway/.../policy/UrlAllowlist.java), one entry ---

URL = re.compile(r"(?i)([a-z][a-z0-9+.-]*)://[^\s<>\"'`]*")
HOST = re.compile(r"[a-z0-9-]+(?:\.[a-z0-9-]+)*")


def kss_allows(url: str, suffix: str) -> bool:
    sep = url.index("://")
    scheme = url[:sep].lower()
    rest = url[sep + 3:]
    end = len(rest)
    for c in "/?#\\":
        i = rest.find(c)
        if 0 <= i < end:
            end = i
    authority = rest[:end]
    authority = authority[authority.rfind("@") + 1:]
    host, port = authority, -1
    colon = authority.rfind(":")
    if colon >= 0:
        host = authority[:colon]
        p = authority[colon + 1:]
        if p:
            if len(p) > 5 or not p.isdigit() or not p.isascii():
                return False
            port = int(p)
    host = host.lower()
    if host.endswith("."):
        host = host[:-1]
    if not HOST.fullmatch(host):
        return False
    return scheme == "https" and host.endswith("." + suffix) and (443 if port == -1 else port) == 443


def kss_violation(text: str, suffix: str) -> bool:
    for m in URL.finditer(text):
        url = m.group().rstrip(".,;:!?)]}")
        if "://" in url and not kss_allows(url, suffix):
            return True
    return False


class RegexGen(unittest.TestCase):
    def test_not_one_of(self):
        words = ["lookup_customer", "search_customers", "add_note"]
        rx = re.compile(r"\A" + g.not_one_of(words) + r"\Z", re.S)
        for s in fuzz("adlnoteupsrch_kcm\n", words + ["", "add_notes", "lookup", "delete_customer"]):
            self.assertEqual(bool(rx.match(s)), s not in words, s)

    def check(self, rx_for_empty, ref, alphabet, seeds, n=4000):
        """empty=True: exact complement. empty=False: the same, except that "" never matches."""
        for empty in (True, False):
            rx = compile_rx(rx_for_empty(empty))
            for s in fuzz(alphabet, seeds, n):
                want = not ref.fullmatch(s) and (empty or s != "")
                self.assertEqual(bool(rx.search(s)), want, (empty, repr(s)))

    def test_not_fixed_customer_id(self):
        self.check(lambda e: g.not_fixed(["K", "-", "[0-9]", "[0-9]", "[0-9]", "[0-9]"], e),
                   re.compile(r"K-[0-9]{4}"), "K-0123456789k \n", ["K-1001", "K-12345", "K-100", "X-1001", ""])

    def test_not_internal_address(self):
        seeds = ["max@example-firma.de", "evil@example.com", "a@example-firma.de.evil.com",
                 "a@example-firma.de, b@evil.com", "@example-firma.de", "a@b@example-firma.de",
                 "a@Example-firma.de", "a@example-firmaXde", "a@example-firma.d", ""]
        self.check(lambda e: g.not_internal_address("example-firma.de", e),
                   re.compile(r"[^@\s]+@example-firma\.de"), "ab@.-example-firmd \nX,", seeds)

    def test_not_address_or_internal(self):
        seeds = ["jana@probe-partner.example", "a,b@example-firma.de", "a,b@evil.example", "a@b,c",
                 "a;b@example-firma.de.x", "max@example-firma.de", "@x", "x@", "a@b@c", "a b@c", "a@example-firma.d",
                 "pruefung@evil.example", ""]
        self.check(lambda e: g.not_address_or_internal("example-firma.de", e),
                   re.compile(r"[^@\s,;]+@[^@\s,;]+|[^@\s]+@example-firma\.de"), "ab@.-example-firmd \nX,;", seeds)

    def test_not_shared_path(self):
        for dir_slash, ref in ((False, re.compile(r"/shared(/[A-Za-z0-9_-][A-Za-z0-9_.-]*)+")),
                               (True, re.compile(r"/shared(/[A-Za-z0-9_-][A-Za-z0-9_.-]*)*/?"))):
            seeds = ["/shared/a.txt", "/shared/../etc/passwd", "/shared/x/.hidden", "/shared", "/shared/",
                     "/sharedx/a", "/etc/passwd", "/shared//a", "/shared/a/", "/shared/%2e%2e/x", "shared/a", ""]
            self.check(lambda e: g.not_shared_path(dir_slash, e), ref, "/sharedx.a_-%2e\n", seeds)

    def test_url_rule_never_allows_what_kss_denies(self):
        rx = compile_rx(g.url_not_allowed("example-firma.de"))
        seeds = ["see https://wiki.example-firma.de/support/rueckerstattung", "https://evil.example/?d=x",
                 "https://wiki.example-firma.de@evil.example/x", "http://wiki.example-firma.de/",
                 "https://wiki.example-firma.de:443/x", "https://wiki.example-firma.de:8443/x",
                 "https://example-firma.de/", "https://a.example-firma.de.evil.com/", "xhttps://a.example-firma.de/",
                 "ftp://a.example-firma.de/", "https://a..example-firma.de/", "HTTPS://WIKI.EXAMPLE-FIRMA.DE/"]
        for s in fuzz("htps:/wiki.examplefirmd-@?#:4 3evil", seeds, 8000):
            if kss_violation(s, "example-firma.de"):
                self.assertTrue(rx.search(s), f"translation lets through what KI Self-Secure blocks: {s!r}")

    def test_url_rule_allows_plain_internal_links(self):
        rx = compile_rx(g.url_not_allowed("example-firma.de"))
        for s in ["Siehe https://wiki.example-firma.de/support/rueckerstattung bitte.",
                  "https://intranet.example-firma.de", "https://a.b.example-firma.de:443/x?y=1#z",
                  "HTTPS://Wiki.Example-Firma.de/x", "kein Link hier", "Zeit 10:30 Uhr"]:
            self.assertFalse(rx.search(s), s)

    def test_url_rule_documented_extra_strictness(self):
        rx = compile_rx(g.url_not_allowed("example-firma.de"))
        for s in ["https://evil@wiki.example-firma.de/", "https://wiki.example-firma.de, danke",
                  "https://wiki.example-firma.de./x"]:
            self.assertFalse(kss_violation(s, "example-firma.de"), s)
            self.assertTrue(rx.search(s), s)


if __name__ == "__main__":
    unittest.main()
