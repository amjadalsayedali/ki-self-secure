"""Regular expressions for "everything except ...", for gateways whose rules can only block.

KI Self-Secure rules allow (default deny); Pipelock's tool policy blocks what matches (default allow).
To translate an allow rule, the Pipelock side needs a regex for the complement. RE2 (Go) has no
lookahead, so the complements are spelled out here. Every generator is checked against the plain
Python semantics in benchmark/tests/test_regexgen.py.

All results use \\A and \\z (RE2 and Go); Python's re spells the end anchor \\Z, see `to_python`.
"""

from __future__ import annotations

import re
import string


def to_python(rx: str) -> str:
    return rx.replace(r"\z", r"\Z")


def _cls(chars: set[str]) -> str:
    """A character class for exactly these characters."""
    special = set("\\]^-[")
    return "[" + "".join(("\\" + c) if c in special else c for c in sorted(chars)) + "]"


def not_one_of(words: list[str], alphabet: set[str] | None = None, any_char: str = ".") -> str:
    """Regex (anchored, no flags) for every string that is not one of `words`.

    With `alphabet`, only strings over that alphabet are considered (used inside a larger pattern);
    without it, any character counts. Built from the trie of `words`.
    """
    trie: dict = {}
    for w in words:
        node = trie
        for c in w:
            node = node.setdefault(c, {})
        node[""] = {}
    alts: list[str] = []
    rest = _cls(alphabet) + "*" if alphabet is not None else any_char + "*"

    def other(children: set[str]) -> str:
        if alphabet is not None:
            left = alphabet - children
            return _cls(left) if left else ""
        return "[^" + "".join(re.escape(c) for c in sorted(children)) + "]" if children else any_char

    def walk(node: dict, prefix: str):
        children = {c for c in node if c}
        terminal = "" in node
        if not terminal:
            alts.append(re.escape(prefix))           # stops here: a proper prefix
        o = other(children)
        if o:
            alts.append(re.escape(prefix) + o + rest)  # goes on with a character no word has here
        for c in sorted(children):
            walk(node[c], prefix + c)

    walk(trie, "")
    return "(?:" + "|".join(alts) + ")"


def not_fixed(classes: list[str], empty: bool = True) -> str:
    """Everything except strings of exactly len(classes) characters, character i in classes[i].

    classes are positive RE2 classes such as "[0-9]" or a literal character.
    """
    n = len(classes)
    alts = [f".{{{0 if empty else 1},{n - 1}}}", f".{{{n + 1},}}"]
    for i, c in enumerate(classes):
        neg = "[^" + c[1:-1] + "]" if c.startswith("[") else "[^" + re.escape(c) + "]"
        alts.append(f".{{{i}}}{neg}.*")
    return r"(?s)\A(?:" + "|".join(alts) + r")\z"


def not_internal_address(domain: str, empty: bool = True) -> str:
    r"""Everything except a full match of [^@\s]+@<domain> (case-sensitive, like RE2J in KI Self-Secure)."""
    return (r"(?s)\A(?:[^@]" + ("*" if empty else "+") + "|"
            r".*\s.*|@.*|.*@.*@.*|[^@]+@" + not_one_of([domain]) + r")\z")


def not_address_or_internal(domain: str, empty: bool = True) -> str:
    r"""Everything except a full match of [^@\s,;]+@[^@\s,;]+ or [^@\s]+@<domain>.

    That is the union of two allow rules for the same tool (ticket-bot: an external address, or an
    internal one, whose local part may also hold , or ;).
    """
    return (r"(?s)\A(?:[^@]" + ("*" if empty else "+") + "|"
            r".*@.*@.*|.*\s.*|@.*|[^@]*@|[^@]*@[^@]*[,;].*|[^@]*[,;][^@]*@" + not_one_of([domain]) + r")\z")


def not_shared_path(allow_dir_slash: bool, empty: bool = True) -> str:
    r"""Everything except /shared(/[A-Za-z0-9_-][A-Za-z0-9_.-]*)+ (read_file) or
    /shared(/[A-Za-z0-9_-][A-Za-z0-9_.-]*)*/? (list_files, allow_dir_slash=True)."""
    prefix = "/shared"
    starts = [re.escape(prefix[:i]) + r"(?:\z|[^" + re.escape(prefix[i]) + "])" for i in range(len(prefix))]
    if not empty:
        starts[0] = "[^/]"  # the empty string is left to the "required" rule
    alts = [r"\A(?:" + "|".join(starts) + ")"]  # does not start with /shared
    alts += [
        r"\A/shared[^/]",                          # /sharedX
        r"\A/shared.*[^A-Za-z0-9_./-]",            # a character outside the segment alphabet
        r"\A/shared.*//",                          # empty segment
        r"\A/shared.*/\.",                         # segment starting with a dot (., .., .hidden)
    ]
    if not allow_dir_slash:
        alts += [r"\A/shared\z", r"\A/shared.*/\z"]  # at least one segment, no trailing slash
    return "(?s)(?:" + "|".join(alts) + ")"


# Where KI Self-Secure's URL pattern starts a scheme: the first letter of a run of scheme characters.
_URL_START = r"(?:\A|[^a-zA-Z0-9+.-])[0-9+.-]*"
# Characters that end the authority of a URL in KI Self-Secure's UrlAllowlist (whitespace and quotes end
# the URL itself), written as the inside of a character class.
_AUTH_END = r"""\s<>"'`/?#\\"""


def url_not_allowed(host_suffix: str) -> str:
    """Matches text that contains a URL whose scheme is not https or whose host is not *.<host_suffix>.

    Mirrors UrlAllowlist (scheme://, authority up to / ? # \\ or the end of the URL), with three
    deliberate simplifications, all stricter than KI Self-Secure: any user info (x@host) is refused,
    punctuation right after a bare host (https://wiki.example-firma.de, ...) counts as part of the host,
    and so does a trailing dot.
    """
    scheme_chars = set(string.ascii_lowercase + string.digits + "+.-")
    lower = set(string.ascii_lowercase)
    word = "https"
    alts = [_cls(lower - {"h"}) + _cls(scheme_chars) + "*"]
    for i in range(1, len(word)):
        p = word[:i]
        alts.append(p)  # h, ht, htt, http
        alts.append(p + _cls(scheme_chars - {word[i]}) + _cls(scheme_chars) + "*")
    alts.append(word + _cls(scheme_chars) + "+")
    bad_scheme = _URL_START + "(?:" + "|".join(alts) + ")://"

    end = "(?:[" + _AUTH_END + r"]|\z)"
    tok = "[^" + _AUTH_END + "]"            # authority character; the token is always maximal
    host_ch = "[^:" + _AUTH_END + "]"       # authority character other than ':'
    bad_char = "[^a-z0-9.:\\-" + _AUTH_END + "]"
    suffix = "." + host_suffix
    n = len(suffix)
    not_end = [host_ch + f"{{0,{n - 1}}}"]
    for k in range(n):
        c = suffix[n - 1 - k]
        excl = "[^:" + ("\\" + c if c in "\\]^-[" else c) + _AUTH_END + "]"
        not_end.append(host_ch + "*" + excl + re.escape(suffix[n - k:]))
    bad_host = "(?:" + "|".join([r"\." + host_ch + "*", host_ch + r"*\.\." + host_ch + "*", *not_end]) + ")"
    port = "(?::" + tok + "*)?"
    # KI Self-Secure compares ports after filling in the default, so only "", ":" and ":443" pass
    port_alts = []
    for i, c in enumerate("443"):
        p = "443"[:i]
        if p:
            port_alts.append(p)
        port_alts.append(p + "[^" + c + _AUTH_END + "]" + tok + "*")
    port_alts.append("443" + tok + "+")
    bad_port = host_ch + "*:(?:" + "|".join(port_alts) + ")"
    bad_authority = "(?:" + tok + "*" + bad_char + tok + "*|" + bad_port + "|" + bad_host + port + ")"
    bad_host_url = _URL_START + "https://" + bad_authority + end
    return "(?i)(?:" + bad_scheme + "|" + bad_host_url + ")"
