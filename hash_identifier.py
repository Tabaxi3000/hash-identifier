"""
hash_identifier.py

Identify what kind of hash a string is, by inspecting its shape

When someone hands you a string of gibberish like
`5f4dcc3b5aa765d61d8327deb882cf99` or `$2b$12$EixZaYVK1fsbw1ZfbX3OXe...`,
the first question is: what algorithm produced it? You can NOT crack
or analyze a hash without knowing what flavor of hash you are looking
at. Every cracking tool — hashcat, john the ripper — needs you to
specify an algorithm before it will start

This script does the looking-at part. Given a hash string, it returns
ranked candidates with a confidence score and a short reason

────────────────────────────────────────────────────────────────────
How identification actually works
────────────────────────────────────────────────────────────────────
There is no magic here. Hash strings carry shape clues

  1. PREFIX. Many modern hashes are stored in "PHC string format" —
     a self-describing format that starts with a marker like `$2b$`
     (bcrypt) or `$argon2id$` (Argon2id). When we see a known prefix
     we know the algorithm with HIGH confidence

  2. LENGTH. Raw hex output of a hash function is always the same
     length: MD5 produces 16 bytes = 32 hex chars; SHA-1 produces 20
     bytes = 40 hex chars; SHA-256 produces 32 bytes = 64 hex chars,
     and so on. Length alone narrows the field

  3. CHARSET. Different formats use different alphabets. Hex hashes
     use only 0-9 and a-f. Base64 uses 0-9, A-Z, a-z, +, /, and =.
     A string with `+` in it is not a hex hash

So our algorithm is: try prefix rules first, fall back to length +
charset rules, return the candidates ranked by confidence

────────────────────────────────────────────────────────────────────
What this script can and cannot do
────────────────────────────────────────────────────────────────────
CAN:    suggest likely algorithms for a hash you found
CANNOT: tell you the password the hash was made from
        (that is hashcat's job — see ../../beginner/hash-cracker)

────────────────────────────────────────────────────────────────────
What this file exposes
────────────────────────────────────────────────────────────────────
  HashCandidate          — one ranked guess (algorithm, confidence,
                           reason, hashcat_mode, crack_difficulty)
  identify(text)         — return ranked candidates for a hash string
  main()                 — CLI entry point used by `hashid <hash>`
"""

# Standard library: parse command-line flags like `--top 3` into a
# nice object so we do not have to slice `sys.argv` by hand.
import argparse

# Standard library: serialize identify() output to machine-readable
# JSON so downstream tools can consume it.
import json

# Standard library: access to interpreter internals — we use it to
# write to stderr and to exit the process with a specific status code.
import sys

# Standard library: `asdict` converts a frozen dataclass to a plain
# dict, which json.dumps can then serialize. `dataclass` turns the
# class into a lightweight record without writing __init__ boilerplate.
from dataclasses import asdict, dataclass

# Standard library: type hints that pin values to fixed sets of
# strings. Mypy catches typos at edit time, before the code runs.
from typing import Literal

# Third-party (rich): the printer that draws the table to the terminal,
# with color and Unicode support.
from rich.console import Console

# Third-party (rich): builds the colored ASCII table we print for
# ranked hash candidates.
from rich.table import Table

# =============================================================================
# Confidence type — only three valid values
# =============================================================================
# `Literal["high", "medium", "low"]` pins the string to one of these
# three values. Mypy will catch a typo like "hgih" at edit time.
# We chose Literal over an Enum because it keeps call sites terse.

Confidence = Literal["high", "medium", "low"]

# =============================================================================
# CrackDifficulty type — how hard is it to crack this hash on a GPU?
# =============================================================================
# "trivial"  → billions of guesses/sec (MD5, SHA-1, raw hex hashes)
# "moderate" → millions to billions but with a cost factor (bcrypt
#              at cost 4, MD5crypt, phpass) — or PBKDF2 at low iter
# "hard"     → thousands of guesses/sec (bcrypt cost 10–11)
# "very_hard"→ hundreds or fewer (Argon2id, bcrypt cost ≥ 12)
#
# These map to the bcrypt cost factor for parameterized algorithms;
# see _bcrypt_crack_difficulty() for the per-cost logic.

CrackDifficulty = Literal["trivial", "moderate", "hard", "very_hard"]


# =============================================================================
# Result type — what identify() returns for each guess
# =============================================================================


@dataclass(frozen = True, slots = True)
class HashCandidate:
    """
    One possible identification of a hash string

    `frozen=True` makes the dataclass immutable — once created, its
    fields cannot change. `slots=True` makes instances lightweight in
    memory. Together these two flags create a clean "value object"

    Fields
    ------
    algorithm
        Human-readable algorithm name like "SHA-256" or "bcrypt"
    confidence
        How sure we are. "high" comes from definitive prefix matches,
        "medium" from length matches that have only one obvious
        candidate, "low" for length matches that could be many things
    reason
        Short explanation we display next to the algorithm name. Keeps
        the output debuggable — the user can see WHY each guess fired
    hashcat_mode
        Numeric mode for hashcat -m (e.g. 0 for MD5, 3200 for bcrypt).
        None when hashcat has no dedicated mode for this algorithm.
    crack_difficulty
        Rough cracking speed category on modern GPU hardware.
        None for non-hash shapes (JWTs, URLs, etc.)
    """
    algorithm: str
    confidence: Confidence
    reason: str
    hashcat_mode: int | None = None
    crack_difficulty: CrackDifficulty | None = None


# =============================================================================
# Prefix rules — strongest signal we have
# =============================================================================
# Modern hashes use PHC-style strings: a leading `$` marker tells you
# exactly what algorithm produced the hash. When we see one of these
# prefixes we report HIGH confidence. The third element of each tuple
# is a short note we include in the reason field
#
# Order matters when prefixes overlap. We list more specific prefixes
# FIRST so they match before generic ones (e.g. `$argon2id$` before
# `$argon2$` would matter if both existed in the table)

PREFIX_RULES: list[tuple[str, str, str]] = [
    # Argon2 family — won the 2015 Password Hashing Competition
    (
        "$argon2id$",
        "Argon2id",
        "modern PHC string, the current standard",
    ),
    (
        "$argon2i$",
        "Argon2i",
        "PHC string, side-channel-resistant variant",
    ),
    (
        "$argon2d$",
        "Argon2d",
        "PHC string, GPU-resistant variant",
    ),

    # bcrypt and its many variants — workhorse for the past 15 years
    (
        "$2y$",
        "bcrypt",
        "bcrypt PHC string, 2y variant (PHP)",
    ),
    (
        "$2b$",
        "bcrypt",
        "bcrypt PHC string, 2b variant (current)",
    ),
    (
        "$2a$",
        "bcrypt",
        "bcrypt PHC string, 2a variant (legacy)",
    ),
    (
        "$2x$",
        "bcrypt",
        "bcrypt PHC string, 2x variant (legacy fix)",
    ),

    # Unix crypt(3) family — what /etc/shadow uses on Linux
    (
        "$6$",
        "SHA-512 crypt",
        "Unix crypt(3) using SHA-512 (default on Linux)",
    ),
    (
        "$5$",
        "SHA-256 crypt",
        "Unix crypt(3) using SHA-256",
    ),
    (
        "$1$",
        "MD5 crypt",
        "Unix crypt(3) using MD5 (legacy, weak)",
    ),

    # Apache htpasswd MD5 variant — same MD5 family as $1$ above but
    # with Apache's own salt-handling tweak. This is the format that
    # `htpasswd -m` emits by default, which makes it FAR more common
    # in the wild than the Unix $1$ form
    (
        "$apr1$",
        "Apache MD5-crypt",
        "Apache htpasswd MD5 variant (`htpasswd -m`)",
    ),

    # yescrypt — newer Linux default in some distributions
    (
        "$y$",
        "yescrypt",
        "PHC string, modern Linux crypt successor",
    ),

    # phpass — used by WordPress, phpBB, and other PHP apps
    (
        "$P$",
        "phpass",
        "WordPress / phpBB password hash",
    ),
    (
        "$H$",
        "phpass",
        "phpBB-style phpass variant",
    ),

    # Drupal 7
    (
        "$S$",
        "Drupal 7 (SHA-512)",
        "Drupal 7 PHC-style hash",
    ),

    # scrypt as some implementations encode it
    (
        "$7$",
        "scrypt",
        "scrypt PHC-style hash",
    ),

    # Django's default — recognizable by the algorithm name in the prefix
    (
        "pbkdf2_sha256$",
        "Django PBKDF2-SHA256",
        "Django default password hash",
    ),
    (
        "pbkdf2_sha1$",
        "Django PBKDF2-SHA1",
        "Django legacy password hash",
    ),
    (
        "bcrypt_sha256$",
        "Django bcrypt-SHA256",
        "Django bcrypt wrapper",
    ),
    (
        "argon2$",
        "Django Argon2",
        "Django Argon2 wrapper",
    ),

    # LDAP password schemes — base64 payload after the marker
    (
        "{SSHA}",
        "LDAP SSHA",
        "LDAP salted SHA-1 (base64 payload)",
    ),
    (
        "{SHA}",
        "LDAP SHA",
        "LDAP SHA-1 (base64 payload)",
    ),
    (
        "{SMD5}",
        "LDAP SMD5",
        "LDAP salted MD5 (base64 payload)",
    ),
    (
        "{MD5}",
        "LDAP MD5",
        "LDAP MD5 (base64 payload)",
    ),
    (
        "{CRYPT}",
        "LDAP CRYPT",
        "LDAP wrapping a crypt(3) hash",
    ),

    # ── Challenge 1.1 additions ──────────────────────────────────────
    # Older Atlassian / Jira PBKDF2-SHA1. Note: `$pbkdf2$` is the
    # Atlassian encoding, NOT the same as Django's `pbkdf2_sha1$`.
    (
        "$pbkdf2$",
        "PBKDF2-SHA1 (Atlassian)",
        "Older Atlassian/Jira PBKDF2-SHA1 hashes",
    ),

    # Apple iCloud Keychain — macOS stores derived keys with this prefix
    (
        "$ml$",
        "macOS PBKDF2-SHA512",
        "Apple iCloud Keychain PBKDF2-SHA512",
    ),

    # LDAP-style PBKDF2 wrapper used by some Atlassian products
    (
        "{x-pbkdf2}",
        "PBKDF2 (LDAP-style)",
        "LDAP-style PBKDF2 wrapper (some Atlassian)",
    ),

    # sha1crypt — a rare crypt(3) variant using SHA-1 instead of SHA-512
    (
        "$sha1$",
        "sha1crypt",
        "Rare crypt(3) SHA-1 variant",
    ),

    # Solaris MD5 crypt — note the COMMA instead of a closing `$`.
    # This is intentional — Solaris used a comma as the field separator
    # in their variant of md5crypt. `$md5,` will not match the generic
    # PHC fallback ($…$…) because the comma breaks the second `$`
    # lookup, so we must list it here explicitly.
    (
        "$md5,",
        "Solaris MD5 crypt",
        "Solaris MD5 crypt — comma separator, not closing `$`",
    ),
]


# =============================================================================
# Length-and-hex rules — fallback when no prefix matched
# =============================================================================
# Raw hash output is always the same length, so a string of N hex chars
# narrows down the algorithm. The list of algorithms for each length is
# sorted by REAL-WORLD prevalence. The first item gets MEDIUM confidence
# (the "most likely default"), the rest LOW (still possible)

# Hex chars are 0-9 plus a-f (or A-F if uppercase)
HEX_CHARSET: frozenset[str] = frozenset("0123456789abcdefABCDEF")

# Uppercase-only hex charset — some formats (MySQL5) ONLY ever emit
# uppercase hex because they print via the `%02X` C format specifier,
# so checking membership in this tighter charset lets us reject
# lowercase strings as false-positives instead of confidently saying
# "yes that is MySQL5" to an obviously hand-edited input
_HEX_UPPER_CHARSET: frozenset[str] = frozenset("0123456789ABCDEF")

# Length-in-hex-chars → list of algorithms, ordered by commonality
HEX_LENGTH_RULES: dict[int, list[str]] = {
    # 16 hex chars = 8 bytes = 64 bits. This is the pre-MySQL-4.1
    # OLD_PASSWORD() output — still produced today by MySQL's
    # OLD_PASSWORD() SQL function for legacy compatibility, and
    # still appears in CTFs and old MySQL breach dumps.
    16: ["MySQL323", "CRC-64"],
    # 24 hex chars = 12 bytes = 96 bits. Tiger-128 uses the first
    # 128 bits of Tiger-192 (the lowest 16 bytes), which comes out
    # to 32 hex chars — but Tiger-128 (a separate truncated variant)
    # outputs 12 bytes = 24 hex chars. (Challenge 1.2)
    24: ["Tiger-128"],
    # 32 hex chars = 16 bytes = 128 bits
    32: ["MD5", "NTLM", "MD4", "RIPEMD-128"],
    # 40 hex chars = 20 bytes = 160 bits
    40: ["SHA-1", "RIPEMD-160"],
    # 48 hex chars = 24 bytes = 192 bits
    48: ["Tiger-192"],
    # 56 hex chars = 28 bytes = 224 bits
    56: ["SHA-224", "SHA3-224"],
    # 64 hex chars = 32 bytes = 256 bits
    64: ["SHA-256", "SHA3-256", "BLAKE2s-256", "RIPEMD-256"],
    # 80 hex chars = 40 bytes = 320 bits (uncommon)
    80: ["RIPEMD-320"],
    # 96 hex chars = 48 bytes = 384 bits
    96: ["SHA-384", "SHA3-384"],
    # 128 hex chars = 64 bytes = 512 bits
    128: ["SHA-512", "SHA3-512", "BLAKE2b-512", "Whirlpool"],
}


# =============================================================================
# Hashcat mode table — numeric -m argument for hashcat (Challenge 2.2)
# =============================================================================
# Source: https://hashcat.net/wiki/doku.php?id=example_hashes
# `None` is used for algorithms that do not have a dedicated hashcat
# mode (rare or too new). The lookup is a plain dict so callers can
# write `HASHCAT_MODES.get(algorithm)` which returns None on miss.

HASHCAT_MODES: dict[str, int] = {
    # Raw hex hashes — cracked at billions of guesses/sec on GPU
    "MD5": 0,
    "MD4": 900,
    "NTLM": 1000,
    "SHA-1": 100,
    "SHA-224": 1300,
    "SHA-256": 1400,
    "SHA-384": 10800,
    "SHA-512": 1700,
    "SHA3-224": 17300,
    "SHA3-256": 17400,
    "SHA3-384": 17500,
    "SHA3-512": 17600,
    "RIPEMD-160": 6000,
    "BLAKE2b-512": 600,
    "Whirlpool": 6100,
    "Tiger-192": 9700,
    # Database-specific formats
    "MySQL323": 200,
    "MySQL5": 300,
    # Legacy Unix formats
    "DES crypt": 1500,
    "MD5 crypt": 500,
    "SHA-256 crypt": 7400,
    "SHA-512 crypt": 1800,
    "sha1crypt": 7300,
    "Apache MD5-crypt": 1600,
    # Modern adaptive hashes (still crackable, just slower)
    "bcrypt": 3200,
    "yescrypt": 15900,
    "phpass": 400,
    "scrypt": 8900,
    # Application-specific
    "Drupal 7 (SHA-512)": 7900,
    "Django PBKDF2-SHA256": 10000,
    "PBKDF2-SHA1 (Atlassian)": 12001,
    # Windows / AD protocols
    "NetNTLMv1": 5500,
    "NetNTLMv2": 5600,
    # LDAP schemes
    "LDAP SHA": 101,
    "LDAP SSHA": 111,
}


# =============================================================================
# Crack difficulty table (Challenge 3.3)
# =============================================================================
# How hard is it to crack one of these hashes on a modern gaming GPU?
# The scale is intentionally coarse — exact throughput varies wildly by
# GPU, wordlist, and rules. The table captures ORDER OF MAGNITUDE gaps:
#
#   trivial   → billions/sec  (MD5, SHA-1, NTLM — no key-stretching)
#   moderate  → millions/sec  (PBKDF2 low-iter, phpass, MD5crypt)
#   hard      → thousands/sec (bcrypt cost 10–11, scrypt)
#   very_hard → hundreds/sec or fewer (Argon2id, bcrypt cost ≥ 12)
#
# For parameterized algorithms (bcrypt, Argon2) the ACTUAL difficulty
# depends on the cost factor embedded in the PHC string — bcrypt cost 4
# cracks faster than cost 12 by orders of magnitude. The `identify()`
# function parses bcrypt cost factors and overrides this table for those
# inputs. The values here are the defaults when no PHC string is present
# (e.g. length-based guesses).

CRACK_DIFFICULTY: dict[str, CrackDifficulty] = {
    # Raw hex — no key-stretching → GPU tears through these
    "MD5": "trivial",
    "MD4": "trivial",
    "NTLM": "trivial",
    "MySQL323": "trivial",
    "MySQL5": "trivial",
    "SHA-1": "trivial",
    "SHA-224": "trivial",
    "SHA-256": "trivial",
    "SHA-384": "trivial",
    "SHA-512": "trivial",
    "SHA3-224": "trivial",
    "SHA3-256": "trivial",
    "SHA3-384": "trivial",
    "SHA3-512": "trivial",
    "RIPEMD-128": "trivial",
    "RIPEMD-160": "trivial",
    "RIPEMD-256": "trivial",
    "RIPEMD-320": "trivial",
    "BLAKE2s-256": "trivial",
    "BLAKE2b-512": "trivial",
    "Tiger-128": "trivial",
    "Tiger-192": "trivial",
    "CRC-64": "trivial",
    "Whirlpool": "trivial",
    "LDAP SHA": "trivial",
    "LDAP SMD5": "trivial",
    "LDAP MD5": "trivial",
    # Legacy crypt(3) / simple PBKDF — some stretching, but weak
    "DES crypt": "moderate",
    "MD5 crypt": "moderate",
    "Apache MD5-crypt": "moderate",
    "SHA-256 crypt": "moderate",
    "SHA-512 crypt": "moderate",
    "sha1crypt": "moderate",
    "phpass": "moderate",
    "LDAP SSHA": "moderate",
    "Drupal 7 (SHA-512)": "moderate",
    "Django PBKDF2-SHA256": "moderate",
    "Django PBKDF2-SHA1": "moderate",
    "PBKDF2-SHA1 (Atlassian)": "moderate",
    "macOS PBKDF2-SHA512": "moderate",
    "PBKDF2 (LDAP-style)": "moderate",
    # Strong adaptive hashes — bcrypt default is cost 12
    # NOTE: bcrypt difficulty is overridden at runtime by parsing the
    # cost factor from the actual PHC string; see _bcrypt_crack_difficulty
    "bcrypt": "hard",
    "scrypt": "hard",
    "Django bcrypt-SHA256": "hard",
    # Memory-hard KDFs — designed to be GPU-unfriendly
    "Argon2id": "very_hard",
    "Argon2i": "very_hard",
    "Argon2d": "very_hard",
    "Django Argon2": "very_hard",
    "yescrypt": "very_hard",
}


# =============================================================================
# Helpers
# =============================================================================


def _is_hex(text: str) -> bool:
    """
    Return True iff every character in text is a hex digit and text is non-empty

    A hash like "5f4dcc..." passes; an empty string or anything with
    a non-hex character fails. We use the HEX_CHARSET frozenset for
    membership tests because `c in frozenset` is O(1) lookup, faster
    than `c in "0123456789abcdef..."` for big inputs
    """
    return bool(text) and all(c in HEX_CHARSET for c in text)


# MySQL5 layout: `*` followed by 40 uppercase hex chars.
_MYSQL5_HEX_BODY_LENGTH = 40
_MYSQL5_TOTAL_LENGTH = _MYSQL5_HEX_BODY_LENGTH + 1


def _is_mysql5(text: str) -> bool:
    """
    Return True for MySQL5 password format: `*` then 40 UPPERCASE hex chars

    MySQL5 stores SHA-1(SHA-1(password)) printed in uppercase hex with
    a leading `*`. Real MySQL5 output uses the `%02X` C format
    specifier, which is uppercase-only. We reject lowercase here so
    we do not return a confident HIGH-confidence "MySQL5" verdict on
    a hand-edited or mistyped string — better to fall through to
    no-match than to lie with conviction
    """
    if len(text) != _MYSQL5_TOTAL_LENGTH or not text.startswith("*"):
        return False
    body = text[1 :]
    return all(c in _HEX_UPPER_CHARSET for c in body)


# Traditional DES crypt — legacy /etc/passwd hashes from pre-shadow
# Unix systems. They have no prefix at all: just 13 characters drawn
# from a specific 64-char alphabet.
_DESCRYPT_CHARSET: frozenset[str] = frozenset(
    "./0123456789"
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    "abcdefghijklmnopqrstuvwxyz"
)
_DESCRYPT_TOTAL_LENGTH = 13


def _is_descrypt(text: str) -> bool:
    """
    Return True for traditional 13-char DES crypt (legacy /etc/passwd)

    No prefix at all — just 13 characters drawn from `./0-9A-Za-z`.
    Old enough that you mostly see it in retro CTFs now, but real
    enough that hashcat still ships a mode (1500) for cracking it.
    We report MEDIUM (not HIGH) confidence on a match because a 13-char
    string in that charset CAN be other things (some session IDs,
    encoded values), and a beginner deserves an honest confidence
    level rather than a false-positive at HIGH
    """
    return (
        len(text) == _DESCRYPT_TOTAL_LENGTH
        and all(c in _DESCRYPT_CHARSET for c in text)
    )


# Base58 — used by Bitcoin addresses and IPFS CIDv0 hashes.
# The alphabet is the full alphanumeric set MINUS four visually
# ambiguous characters: 0 (zero), O (capital-o), I (capital-i),
# l (lowercase-L). Bitcoin addresses are 26–35 chars; IPFS CIDv0
# hashes are 46 chars. We set a floor of 20 to avoid false-positives
# on short alphanumeric tokens like API keys.
_BASE58_CHARSET: frozenset[str] = frozenset(
    "123456789"
    "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
)
_BASE58_MIN_LENGTH = 20

# Base32 — used by TOTP secrets (RFC 4648), some Tor onion addresses,
# and IPFS CIDv1 hashes. Alphabet is A–Z plus digits 2–7 (= is used
# for padding). We enforce a minimum length to avoid matching random
# short words, and we require at least one letter so a pure-digit
# string (which cannot be valid base32 data) is excluded.
_BASE32_CHARSET: frozenset[str] = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567=")
_BASE32_MIN_LENGTH = 16


# =============================================================================
# _candidate() — factory that fills in hashcat_mode and crack_difficulty
# =============================================================================
# Every HashCandidate construction site needs the same two lookups:
# HASHCAT_MODES.get(algorithm) and CRACK_DIFFICULTY.get(algorithm).
# Centralising those lookups here means new algorithms only need a
# row in the data table — not a change to every caller.


def _candidate(
    algorithm: str,
    confidence: Confidence,
    reason: str,
) -> HashCandidate:
    return HashCandidate(
        algorithm = algorithm,
        confidence = confidence,
        reason = reason,
        hashcat_mode = HASHCAT_MODES.get(algorithm),
        crack_difficulty = CRACK_DIFFICULTY.get(algorithm),
    )


# =============================================================================
# _bcrypt_crack_difficulty() — parse cost factor for realistic rating
# =============================================================================
# bcrypt embeds its own cost factor in the PHC string:
#   $2b$<cost>$<22-char salt><31-char hash>
# Cost 4 is far weaker than cost 12 (the current default). Reading
# the actual cost gives the user an honest picture rather than a
# blanket "hard" label for all bcrypt hashes.


def _bcrypt_crack_difficulty(text: str) -> CrackDifficulty:
    """
    Return crack difficulty for a bcrypt hash based on its cost factor

    bcrypt cost doubles the work per unit increase. The thresholds below
    are calibrated to a high-end gaming GPU (RTX 4090) circa 2024–2025:
      cost ≤  6  → ~millions/sec  → moderate
      cost 7–11  → ~thousands/sec → hard
      cost ≥ 12  → ~hundreds/sec  → very_hard
    """
    parts = text.split("$")
    # layout: ["", "2b", "<cost>", "<salt+hash>"]
    if len(parts) >= 3:
        try:
            cost = int(parts[2])
            if cost <= 6:
                return "moderate"
            if cost <= 11:
                return "hard"
            return "very_hard"
        except ValueError:
            pass
    return "hard"  # safe default when we cannot parse


# =============================================================================
# The actual identifier
# =============================================================================
# pylint flags this function for having many return statements and many
# branches. That is the cost of writing the function as six numbered,
# linear steps — each step gets its own short block and returns the
# moment it finds a match, which is the structure that maps cleanly
# onto the docstring. Refactoring into helper functions would obscure
# the pedagogical line-by-line flow, so we accept the extra returns
# here as a deliberate teaching choice and silence the two warnings
# pylint: disable=too-many-return-statements,too-many-branches


def identify(raw_input: str) -> list[HashCandidate]:
    """
    Return ranked candidates for what algorithm produced `raw_input`

    Algorithm
    ---------
    Whitespace is trimmed from `raw_input` first. Then the six
    matching steps below run in order — each step's labeled comment
    (`# ----- Step N: ... -----`) inside the function body matches
    the number in this list, so the docstring and the code stay in
    lockstep:

    1. Walk the PREFIX_RULES table. The first prefix that matches
       wins (HIGH confidence). Each table row is unique enough that
       at most one entry can match a given input. bcrypt hashes get
       dynamic difficulty derived from their embedded cost factor.
    2. Check special non-PHC formats in order — NetNTLMv1/v2
       challenge-response records, MySQL5 (`*<40 hex>`), and the
       legacy 13-char DES crypt. Each has a distinctive shape that
       takes precedence over generic length-based matching
    3. If the input is pure hex, look up its length in
       HEX_LENGTH_RULES and report each candidate. The first entry
       at each length gets MEDIUM confidence (the modern default);
       the rest LOW
    4. If the input has a `$<algo>$...` shape but no PREFIX_RULES
       row matched, fall back to a generic PHC string match — LOW
       confidence because we only matched the shape, not a specific
       rule
    5. Shape hints for inputs that are NOT hashes at all: URLs,
       0x-prefixed hex (Ethereum / memory addresses), JWTs, base64
       blobs, base58 strings (Bitcoin addresses / IPFS), and base32
       strings (TOTP secrets / Tor onion addresses). LOW confidence
       — these are shape hints, not certainties
    6. If nothing matched at all, return an empty list

    Parameters
    ----------
    raw_input
        The hash string to identify. Whitespace is trimmed before
        analysis but the rest is treated literally — case matters
        because some algorithms use uppercase output

    Returns
    -------
    list[HashCandidate]
        Possibly empty. When non-empty, candidates are ordered by
        confidence (high before medium before low) and within each
        confidence band by likelihood
    """
    # Trim whitespace — copy-pasted hashes often arrive with trailing
    # newlines or leading spaces. We do not modify case because some
    # formats are case-sensitive
    text = raw_input.strip()

    if not text:
        return []

    # ----- Step 1: prefix rules -----
    # Walk the table top-to-bottom. Entries in PREFIX_RULES are crafted
    # so that no two of them can EVER both match the same input — the
    # first prefix that matches is THE match. So we return it right
    # away instead of continuing the loop. HIGH confidence is the
    # right label because a known prefix is a definitive self-
    # identification: the hash literally announces what algorithm
    # produced it, we are not guessing.
    #
    # bcrypt is special: its cost factor (embedded in the PHC string)
    # changes the difficulty by orders of magnitude, so we parse it
    # and override the static CRACK_DIFFICULTY table entry.
    for prefix, algorithm, note in PREFIX_RULES:
        if text.startswith(prefix):
            if algorithm == "bcrypt":
                difficulty: CrackDifficulty | None = _bcrypt_crack_difficulty(
                    text
                )
            else:
                difficulty = CRACK_DIFFICULTY.get(algorithm)
            return [
                HashCandidate(
                    algorithm = algorithm,
                    confidence = "high",
                    reason = f"prefix `{prefix}` — {note}",
                    hashcat_mode = HASHCAT_MODES.get(algorithm),
                    crack_difficulty = difficulty,
                )
            ]

    # ----- Step 2: special non-PHC formats -----
    # Formats that do not fit the `$algo$...` PHC mold but still have
    # unmistakable shapes. We check each in turn before falling through
    # to the generic length-based step

    # NetNTLMv1 / NetNTLMv2 — the dominant outputs of AD pentest tools
    # like Responder, secretsdump, ntlmrelayx, and Inveigh.
    if "::" in text and text.count(":") >= 4:
        parts = text.split(":")
        # NetNTLMv2: user :: domain : challenge : hmac(32 hex) : blob
        if (len(parts) >= 6 and len(parts[4]) == 32 and _is_hex(parts[4])):
            return [
                _candidate(
                    "NetNTLMv2",
                    "high",
                    "user::domain:challenge:hmac(32 hex):blob shape",
                )
            ]
        # NetNTLMv1: user :: domain : lmhash(48 hex) : nthash(48 hex) : challenge
        if (len(parts) >= 6 and len(parts[3]) == 48 and _is_hex(parts[3])):
            return [
                _candidate(
                    "NetNTLMv1",
                    "high",
                    "user::domain:lm(48 hex):nt(48 hex):challenge shape",
                )
            ]

    # MySQL5 — literal `*` + 40 uppercase hex chars
    if _is_mysql5(text):
        return [
            _candidate(
                "MySQL5",
                "high",
                "starts with `*` followed by 40 uppercase hex chars",
            )
        ]

    # Traditional 13-char DES crypt — legacy /etc/passwd format
    if _is_descrypt(text):
        return [
            _candidate(
                "DES crypt",
                "medium",
                "13 chars in `./0-9A-Za-z` — legacy /etc/passwd format",
            )
        ]

    # ----- Step 3: length + hex charset -----
    if _is_hex(text):
        algorithms = HEX_LENGTH_RULES.get(len(text), [])
        candidates: list[HashCandidate] = []
        for index, algorithm in enumerate(algorithms):
            # The first listed algorithm for each length is the modern
            # default and gets MEDIUM confidence. The rest are still
            # possible but less common in 2026 — LOW confidence
            confidence: Confidence = "medium" if index == 0 else "low"
            label = (
                "most likely candidate at this length"
                if index == 0 else "also possible at this length"
            )
            candidates.append(
                _candidate(
                    algorithm,
                    confidence,
                    f"{len(text)} hex chars — {label}",
                )
            )
        return candidates

    # ----- Step 4: generic PHC string fallback -----
    # If the input starts with `$<name>$...` and <name> looks like a
    # plausible algorithm identifier, it is almost certainly a PHC
    # string from an algorithm we do not have a specific rule for.
    if text.startswith("$"):
        rest = text[1 :]
        if "$" in rest:
            algo_name = rest.split("$", 1)[0]
            if algo_name and all(
                c.isalnum() or c in "-_" for c in algo_name
            ):
                return [
                    _candidate(
                        f"PHC string ({algo_name})",
                        "low",
                        f"`${algo_name}$...` shape — generic PHC, no specific rule",
                    )
                ]

    # ----- Step 5: not-a-hash shape hints -----
    # Beginners often paste non-hash content into a hash identifier.
    # Returning a shape-hint at LOW confidence is more educational than
    # a silent no-match: the user finds out WHAT they pasted.

    # URLs — the most unambiguous non-hash shape
    if text.startswith("http://") or text.startswith("https://"):
        return [
            _candidate(
                "URL (not a hash)",
                "low",
                "starts with http:// or https:// — this is a URL",
            )
        ]

    # 0x-prefixed hex — Ethereum addresses, memory dumps, C hex literals
    if (
        (text.startswith("0x") or text.startswith("0X"))
        and len(text) > 4
        and _is_hex(text[2 :])
    ):
        return [
            _candidate(
                "0x-prefixed hex (not a hash)",
                "low",
                "0x prefix — Ethereum address, memory address, or hex literal",
            )
        ]

    # JWTs always begin with `eyJ` because their JSON header
    # `{"alg":...}` base64-encodes to a string starting with those
    # three characters (`{"` → base64 → `eyI`/`eyJ`)
    if text.startswith("eyJ"):
        return [
            _candidate(
                "JWT (not a hash)",
                "low",
                "leading `eyJ` is base64 of `{\"` — JWT, not a hash",
            )
        ]

    # Hex hashes NEVER contain `+`, `/`, or `=`. If our input does,
    # it is almost certainly base64-encoded data of some kind.
    if any(c in text for c in "+/=") and len(text) > 8:
        return [
            _candidate(
                "Base64 blob (not a hash)",
                "low",
                "contains base64-only chars (`+`, `/`, `=`)",
            )
        ]

    # Base32 — used by TOTP secrets (RFC 4648), some Tor v2 onion
    # addresses, and IPFS CIDv1. Checked BEFORE base58 because the
    # base32 alphabet (uppercase A–Z plus digits 2–7) is a strict
    # subset of base58, so a TOTP secret would otherwise be
    # misidentified as a Bitcoin address. We require at least one
    # letter so a pure-digit string (which cannot be valid base32)
    # is excluded, and we reject lowercase because real base32 is
    # always uppercase.
    if (
        len(text) >= _BASE32_MIN_LENGTH
        and all(c in _BASE32_CHARSET for c in text)
        and any(c.isalpha() for c in text)
        and text == text.upper()
    ):
        return [
            _candidate(
                "Base32 (not a hash)",
                "low",
                "all chars in base32 alphabet (A–Z, 2–7) — TOTP secret or onion address",
            )
        ]

    # Base58 — used by Bitcoin addresses and IPFS CIDv0 hashes.
    # We only flag strings ≥ 20 chars to avoid short alphanumeric
    # tokens (API keys, session IDs) that happen to use the same
    # alphabet.
    if (
        len(text) >= _BASE58_MIN_LENGTH
        and all(c in _BASE58_CHARSET for c in text)
    ):
        return [
            _candidate(
                "Base58 (not a hash)",
                "low",
                "all chars in base58 alphabet — Bitcoin address or IPFS CIDv0",
            )
        ]

    # ----- Step 6: nothing matched -----
    return []


# =============================================================================
# _classify_field() — label a single colon-split field (Challenge 3.1)
# =============================================================================


def _classify_field(text: str) -> tuple[str, list[HashCandidate]]:
    """
    Classify one colon-split field from a breach-dump record

    Returns a (label, candidates) pair where label is a human-readable
    field type ("hash", "username", "salt/token", etc.) and candidates
    is the output of identify() (may be empty).

    Heuristics (weakest first):
      - empty string → "empty"
      - identify() returns high/medium confidence → "hash"
      - all-alphabetic + short → "username"
      - all-digit → "number"
      - identify() returns low confidence → "possible hash"
      - short alphanumeric with no match → "salt/token"
      - anything else → "unknown"
    """
    if not text:
        return "empty", []
    candidates = identify(text)
    if candidates and candidates[0].confidence in ("high", "medium"):
        return "hash", candidates
    if text.isalpha() and 1 <= len(text) <= 32:
        return "username", []
    if text.isdigit():
        return "number", []
    if candidates:
        return "possible hash", candidates
    if text.isalnum() and len(text) < 16:
        return "salt/token", []
    return "unknown", []


# =============================================================================
# CLI — argparse + rich tables
# =============================================================================


def _build_argument_parser() -> argparse.ArgumentParser:
    """
    Construct the argparse parser used by main()

    Pulled out into its own function so tests can call it without
    actually running the CLI. Each argument is documented inline.
    """
    parser = argparse.ArgumentParser(
        prog = "hashid",
        description = (
            "Identify a hash string by prefix, length, and charset. "
            "Returns ranked candidates with confidence and reasoning."
        ),
    )
    parser.add_argument(
        "hash",
        nargs = "?",
        help = (
            "The hash string to identify (wrap in single quotes if it "
            "contains $). Omit to read from stdin."
        ),
    )
    parser.add_argument(
        "--top",
        "-n",
        type = int,
        default = 5,
        help = "Show at most this many candidates (default: 5).",
    )
    # Challenge 1.3 — machine-readable output
    parser.add_argument(
        "--json",
        action = "store_true",
        help = (
            "Output results as JSON instead of a colored table. "
            "JSON includes an 'input' field so downstream tools know "
            "what was identified."
        ),
    )
    # Challenge 2.1 — batch file input
    parser.add_argument(
        "--file",
        "-f",
        type = argparse.FileType("r"),
        default = None,
        metavar = "FILE",
        help = (
            "Read hashes from FILE, one per line. "
            "Output is one result line per input hash."
        ),
    )
    # Challenge 3.1 — split mode for breach dump records
    parser.add_argument(
        "--split",
        action = "store_true",
        help = (
            "Split the input on colons and identify each field "
            "independently (breach dump format: user:hash:salt)."
        ),
    )
    return parser


def _render_table(
    raw_input: str,
    candidates: list[HashCandidate],
    console: Console,
) -> None:
    """
    Print a rich Table showing the identified candidates

    Adds optional hashcat-mode and crack-difficulty columns only when
    at least one candidate has data for them — keeps the table clean
    for not-a-hash results that don't carry those fields.
    """
    table = Table(
        title = f"Candidates for: {raw_input.strip()}",
        title_style = "bold cyan",
        show_lines = False,
    )
    table.add_column("algorithm", style = "bold white", no_wrap = True)
    table.add_column("confidence", no_wrap = True)

    # Conditionally add extra columns so the table does not look sparse
    # when the only candidates are "JWT (not a hash)" style hints.
    show_mode = any(c.hashcat_mode is not None for c in candidates)
    show_difficulty = any(c.crack_difficulty is not None for c in candidates)

    if show_mode:
        table.add_column("hashcat -m", no_wrap = True, style = "cyan")
    if show_difficulty:
        table.add_column("difficulty", no_wrap = True)

    table.add_column("reason", style = "dim")

    # Confidence colors: green → yellow → cyan reads "strong, weaker,
    # weakest" without using red (reserved for error messages).
    confidence_colors: dict[Confidence, str] = {
        "high": "green",
        "medium": "yellow",
        "low": "cyan",
    }
    # Difficulty colors: red = dangerous (trivial), green = safe (hard).
    # Counter-intuitive at first glance but correct from a security
    # perspective — you WANT your hashes to be green.
    difficulty_colors: dict[CrackDifficulty, str] = {
        "trivial": "red",
        "moderate": "yellow",
        "hard": "green",
        "very_hard": "bold green",
    }

    for candidate in candidates:
        conf_color = confidence_colors[candidate.confidence]
        row: list[str] = [
            candidate.algorithm,
            f"[{conf_color}]{candidate.confidence}[/{conf_color}]",
        ]
        if show_mode:
            mode_str = (
                str(candidate.hashcat_mode)
                if candidate.hashcat_mode is not None else "—"
            )
            row.append(mode_str)
        if show_difficulty:
            if candidate.crack_difficulty is not None:
                dc = difficulty_colors[candidate.crack_difficulty]
                row.append(
                    f"[{dc}]{candidate.crack_difficulty}[/{dc}]"
                )
            else:
                row.append("—")
        row.append(candidate.reason)
        table.add_row(*row)

    console.print(table)


def _render_json(
    raw_input: str,
    candidates: list[HashCandidate],
) -> None:
    """Print identified candidates as a JSON object to stdout (Challenge 1.3)"""
    output = {
        "input": raw_input,
        "candidates": [asdict(c) for c in candidates],
    }
    print(json.dumps(output, indent = 2))


def _render_split_table(raw_input: str, console: Console) -> None:
    """
    Split raw_input on colons and show a field-type analysis table (Challenge 3.1)

    Each field is classified as hash / username / number /
    salt-or-token / possible-hash / unknown. Useful for decoding the
    structure of breach-dump lines like `user:hash:salt`.
    """
    fields = raw_input.split(":")
    short_title = (
        raw_input[:60] + "…" if len(raw_input) > 60 else raw_input
    )
    table = Table(
        title = f"Split analysis: {short_title}",
        title_style = "bold cyan",
        show_lines = True,
    )
    table.add_column("#", style = "dim", no_wrap = True)
    table.add_column("value", style = "bold white")
    table.add_column("type", no_wrap = True)
    table.add_column("top candidate", style = "dim")

    type_colors: dict[str, str] = {
        "hash": "green",
        "possible hash": "yellow",
        "username": "cyan",
        "number": "blue",
        "salt/token": "magenta",
        "empty": "dim",
        "unknown": "dim",
    }

    for i, field in enumerate(fields):
        field_type, candidates = _classify_field(field)
        top_str = ""
        if candidates:
            top = candidates[0]
            top_str = f"{top.algorithm} ({top.confidence})"
        color = type_colors.get(field_type, "white")
        display_value = (
            field[:40] + "…" if len(field) > 40 else field
        )
        table.add_row(
            str(i + 1),
            display_value,
            f"[{color}]{field_type}[/{color}]",
            top_str,
        )
    console.print(table)


def main() -> int:
    """
    CLI entry point — return an exit code (0 = ok, 1 = nothing found)

    Wrapping the body in a function (instead of running at module
    import time) means the test suite can import this module without
    accidentally executing the CLI
    """
    parser = _build_argument_parser()
    args = parser.parse_args()
    console = Console()

    # --- Split mode (Challenge 3.1) ---
    # Must be checked before batch mode since `hash` is now optional.
    if args.split:
        if not args.hash:
            console.print(
                "[red]--split requires a positional hash argument.[/red] "
                "Example: hashid --split 'alice:5f4dcc3b5...:salt123'"
            )
            return 1
        _render_split_table(args.hash, console)
        return 0

    # --- Batch mode: --file or stdin (Challenge 2.1) ---
    # When no positional `hash` argument is given, read from --file or
    # standard input. Output is one result line per input hash to keep
    # the output grep-friendly.
    if args.file is not None or args.hash is None:
        source = args.file if args.file is not None else sys.stdin
        lines = [line.rstrip("\n") for line in source if line.strip()]

        if args.json:
            # Batch JSON: a top-level array of {input, candidates} objects
            results = []
            for line in lines:
                trimmed = identify(line)[: args.top]
                results.append(
                    {
                        "input": line,
                        "candidates": [asdict(c) for c in trimmed],
                    }
                )
            print(json.dumps(results, indent = 2))
        else:
            for line in lines:
                candidates = identify(line)[: args.top]
                if candidates:
                    top = candidates[0]
                    mode_part = (
                        f"  [m={top.hashcat_mode}]"
                        if top.hashcat_mode is not None else ""
                    )
                    console.print(
                        f"{line}  =>  "
                        f"{top.algorithm} ({top.confidence}){mode_part}"
                    )
                else:
                    console.print(f"{line}  =>  [dim][no match][/dim]")
        return 0

    # --- Single hash mode ---
    candidates = identify(args.hash)

    if not candidates:
        # `[red]...[/red]` is rich's inline color markup
        console.print(
            "[red]No identification possible.[/red] "
            "Input did not match any known prefix, special format, "
            "or hex length."
        )
        return 1

    # Trim to the requested top-N
    trimmed = candidates[: args.top]

    if args.json:
        # Challenge 1.3 — machine-readable output with `input` field
        _render_json(args.hash, trimmed)
    else:
        _render_table(args.hash, trimmed, console)

        # Helpful nudge — point the user at the cracker once they know
        # what algorithm to target. Include the exact hashcat command
        # when a mode is known (Challenge 2.2).
        if trimmed[0].confidence == "high":
            top = trimmed[0]
            if top.hashcat_mode is not None:
                short_hash = args.hash[:30] + (
                    "…" if len(args.hash) > 30 else ""
                )
                console.print(
                    f"\n[dim]Next step: hashcat -m {top.hashcat_mode}"
                    f" -a 0 '{short_hash}' wordlist.txt[/dim]"
                )
            else:
                console.print(
                    "\n[dim]Next step: try the matching cracker mode "
                    "(see ../../beginner/hash-cracker).[/dim]"
                )

    return 0


# Standard "if invoked directly as a script" guard — lets the file be
# imported by tests without firing main()
if __name__ == "__main__":
    sys.exit(main())
