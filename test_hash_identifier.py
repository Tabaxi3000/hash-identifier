"""
test_hash_identifier.py

Pytest suite for hash_identifier.py

Pattern for every test:
  1. Call identify() with a sample input
  2. Assert the expected algorithm, confidence, and (for new fields)
     hashcat_mode and crack_difficulty

Run with:  just test
"""

import dataclasses
import json

import pytest

from hash_identifier import (
    PREFIX_RULES,
    HEX_LENGTH_RULES,
    HASHCAT_MODES,
    CRACK_DIFFICULTY,
    HashCandidate,
    _bcrypt_crack_difficulty,
    _classify_field,
    identify,
)


# =============================================================================
# Helpers
# =============================================================================


def top(candidates: list[HashCandidate]) -> HashCandidate:
    """Return the top candidate, failing the test if the list is empty."""
    assert candidates, "identify() returned no candidates"
    return candidates[0]


# =============================================================================
# Meta-test — every PREFIX_RULES entry fires with HIGH confidence
# (Challenge 1.1 validation)
# =============================================================================


def test_every_prefix_rule_is_recognized_with_high_confidence() -> None:
    """
    Every row in PREFIX_RULES must produce a HIGH-confidence candidate
    whose algorithm matches the expected value.

    This test is data-driven: if you add a new row to PREFIX_RULES, this
    test automatically exercises it. The sample input is prefix + dummy
    payload; for most formats the payload is never inspected.
    """
    for prefix, expected_algorithm, _ in PREFIX_RULES:
        sample = prefix + "test_payload_for_meta_test"
        candidates = identify(sample)
        assert candidates, (
            f"identify() returned no candidates for prefix {prefix!r}"
        )
        assert candidates[0].confidence == "high", (
            f"Expected HIGH confidence for prefix {prefix!r}, "
            f"got {candidates[0].confidence!r}"
        )
        assert candidates[0].algorithm == expected_algorithm, (
            f"Expected algorithm {expected_algorithm!r} for prefix "
            f"{prefix!r}, got {candidates[0].algorithm!r}"
        )


# =============================================================================
# Existing prefix rules (smoke tests)
# =============================================================================


def test_argon2id_prefix_is_recognized() -> None:
    sample = "$argon2id$v=19$m=65536,t=2,p=1$c29tZXNhbHQ$RdescudvJCsgt3ub+b+dWRWJTmaaJObG"
    c = top(identify(sample))
    assert c.algorithm == "Argon2id"
    assert c.confidence == "high"


def test_bcrypt_2b_prefix_is_recognized() -> None:
    sample = "$2b$12$EixZaYVK1fsbw1ZfbX3OXePaWxn96p36WQoeG6Lruj3vjPGga31lW"
    c = top(identify(sample))
    assert c.algorithm == "bcrypt"
    assert c.confidence == "high"


def test_sha512crypt_prefix_is_recognized() -> None:
    c = top(identify("$6$rounds=5000$salt$hash"))
    assert c.algorithm == "SHA-512 crypt"
    assert c.confidence == "high"


def test_phpass_prefix_is_recognized() -> None:
    c = top(identify("$P$Bsalt1234567890AbCdEfGhIjK"))
    assert c.algorithm == "phpass"
    assert c.confidence == "high"


def test_django_pbkdf2_sha256_prefix_is_recognized() -> None:
    c = top(identify("pbkdf2_sha256$260000$salt$hash"))
    assert c.algorithm == "Django PBKDF2-SHA256"
    assert c.confidence == "high"


def test_ldap_ssha_prefix_is_recognized() -> None:
    c = top(identify("{SSHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g="))
    assert c.algorithm == "LDAP SSHA"
    assert c.confidence == "high"


# =============================================================================
# Challenge 1.1 — new prefix rules
# =============================================================================


def test_pbkdf2_sha1_atlassian_prefix_is_recognized() -> None:
    c = top(identify("$pbkdf2$iterations=10000$salt$hash"))
    assert c.algorithm == "PBKDF2-SHA1 (Atlassian)"
    assert c.confidence == "high"


def test_macos_pbkdf2_sha512_prefix_is_recognized() -> None:
    c = top(identify("$ml$iterations=35390$salt$hash"))
    assert c.algorithm == "macOS PBKDF2-SHA512"
    assert c.confidence == "high"


def test_x_pbkdf2_ldap_prefix_is_recognized() -> None:
    c = top(identify("{x-pbkdf2}sha512:Hmac:iterations=1000:salt:hash"))
    assert c.algorithm == "PBKDF2 (LDAP-style)"
    assert c.confidence == "high"


def test_sha1crypt_prefix_is_recognized() -> None:
    c = top(identify("$sha1$40000$somebase64salt$somehashvalue"))
    assert c.algorithm == "sha1crypt"
    assert c.confidence == "high"


def test_solaris_md5_crypt_prefix_is_recognized() -> None:
    # Note: the comma is the separator, NOT a closing `$`
    c = top(identify("$md5,rounds=5000$salt$hash"))
    assert c.algorithm == "Solaris MD5 crypt"
    assert c.confidence == "high"


# =============================================================================
# Challenge 1.2 — Tiger-128 (24 hex chars)
# =============================================================================


def test_tiger128_length_returns_tiger128() -> None:
    sample = "a" * 24  # 24 valid hex chars
    candidates = identify(sample)
    assert candidates, "24-char hex string returned no candidates"
    assert candidates[0].algorithm == "Tiger-128"
    assert candidates[0].confidence == "medium"


def test_tiger128_reason_mentions_hex_chars() -> None:
    sample = "f" * 24
    c = top(identify(sample))
    assert "24" in c.reason and "hex" in c.reason


def test_non_hex_24_char_string_is_not_tiger128() -> None:
    # 'g' is not a hex character, so _is_hex() returns False and step 3
    # is skipped — the 24-char rule never fires.
    sample = "g" * 24
    candidates = identify(sample)
    # The string might match base58, base32, or nothing at all.
    # The important guarantee: Tiger-128 must NOT appear.
    assert not any(c.algorithm == "Tiger-128" for c in candidates)


# =============================================================================
# Challenge 1.3 — JSON output structure
# =============================================================================


def test_hashcandidate_is_json_serializable() -> None:
    """dataclasses.asdict() + json.dumps() must not raise for any candidate."""
    sample = "5f4dcc3b5aa765d61d8327deb882cf99"
    candidates = identify(sample)
    for c in candidates:
        serialized = json.dumps(dataclasses.asdict(c))
        loaded = json.loads(serialized)
        assert loaded["algorithm"] == c.algorithm
        assert loaded["confidence"] == c.confidence


def test_json_output_has_input_field() -> None:
    """The JSON structure used by _render_json() must include 'input'."""
    raw = "5f4dcc3b5aa765d61d8327deb882cf99"
    candidates = identify(raw)
    output = {
        "input": raw,
        "candidates": [dataclasses.asdict(c) for c in candidates],
    }
    assert output["input"] == raw
    assert isinstance(output["candidates"], list)
    assert len(output["candidates"]) > 0


def test_json_output_pretty_prints_with_indent() -> None:
    raw = "5f4dcc3b5aa765d61d8327deb882cf99"
    candidates = identify(raw)
    output = {
        "input": raw,
        "candidates": [dataclasses.asdict(c) for c in candidates],
    }
    dumped = json.dumps(output, indent=2)
    assert "\n" in dumped  # indent=2 produces newlines
    assert "  " in dumped   # and leading spaces


# =============================================================================
# Existing hex-length rules
# =============================================================================


def test_md5_32_hex_chars() -> None:
    # Classic 'password' MD5
    c = top(identify("5f4dcc3b5aa765d61d8327deb882cf99"))
    assert c.algorithm == "MD5"
    assert c.confidence == "medium"


def test_sha1_40_hex_chars() -> None:
    c = top(identify("5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8"))
    assert c.algorithm == "SHA-1"
    assert c.confidence == "medium"


def test_sha256_64_hex_chars() -> None:
    sample = "a" * 64
    c = top(identify(sample))
    assert c.algorithm == "SHA-256"
    assert c.confidence == "medium"


def test_sha512_128_hex_chars() -> None:
    sample = "b" * 128
    c = top(identify(sample))
    assert c.algorithm == "SHA-512"
    assert c.confidence == "medium"


def test_unknown_hex_length_returns_empty() -> None:
    # 17 hex chars — not in HEX_LENGTH_RULES
    sample = "a" * 17
    candidates = identify(sample)
    assert candidates == []


def test_multiple_candidates_at_32_hex_chars() -> None:
    sample = "f" * 32
    candidates = identify(sample)
    algorithms = [c.algorithm for c in candidates]
    assert "MD5" in algorithms
    assert "NTLM" in algorithms


def test_candidates_ordered_medium_before_low() -> None:
    sample = "f" * 32
    candidates = identify(sample)
    confidences = [c.confidence for c in candidates]
    # First must be medium; any that follow must be low
    assert confidences[0] == "medium"
    assert all(conf == "low" for conf in confidences[1 :])


# =============================================================================
# Special format detectors
# =============================================================================


def test_mysql5_format_is_recognized() -> None:
    c = top(identify("*6BB4837EB74329105EE4568DDA7DC67ED2CA2AD9"))
    assert c.algorithm == "MySQL5"
    assert c.confidence == "high"


def test_mysql5_lowercase_body_is_rejected() -> None:
    # Lowercase body → not real MySQL5 output → must NOT get MySQL5
    lowercase = "*" + "a" * 40
    candidates = identify(lowercase)
    assert not any(c.algorithm == "MySQL5" for c in candidates)


def test_descrypt_13_char_medium_confidence() -> None:
    sample = "aL67R.pkQRmes"  # 13 chars from DES crypt charset
    c = top(identify(sample))
    assert c.algorithm == "DES crypt"
    assert c.confidence == "medium"


def test_netntlmv2_is_recognized() -> None:
    sample = (
        "alice::DOMAIN"
        ":1122334455667788"
        ":" + "a" * 32 + ":"
        + "0101000000000000" + "b" * 32
    )
    c = top(identify(sample))
    assert c.algorithm == "NetNTLMv2"
    assert c.confidence == "high"


def test_netntlmv1_is_recognized() -> None:
    sample = (
        "bob::DOMAIN"
        ":" + "c" * 48
        + ":" + "d" * 48
        + ":1234567890abcdef"
    )
    c = top(identify(sample))
    assert c.algorithm == "NetNTLMv1"
    assert c.confidence == "high"


# =============================================================================
# Challenge 2.2 — hashcat mode hints
# =============================================================================


def test_md5_has_hashcat_mode_0() -> None:
    c = top(identify("5f4dcc3b5aa765d61d8327deb882cf99"))
    assert c.hashcat_mode == 0


def test_sha1_has_hashcat_mode_100() -> None:
    c = top(identify("5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8"))
    assert c.hashcat_mode == 100


def test_sha256_has_hashcat_mode_1400() -> None:
    c = top(identify("a" * 64))
    assert c.hashcat_mode == 1400


def test_sha512_has_hashcat_mode_1700() -> None:
    c = top(identify("b" * 128))
    assert c.hashcat_mode == 1700


def test_ntlm_has_hashcat_mode_1000() -> None:
    candidates = identify("f" * 32)
    ntlm = next(c for c in candidates if c.algorithm == "NTLM")
    assert ntlm.hashcat_mode == 1000


def test_bcrypt_has_hashcat_mode_3200() -> None:
    sample = "$2b$12$EixZaYVK1fsbw1ZfbX3OXePaWxn96p36WQoeG6Lruj3vjPGga31lW"
    c = top(identify(sample))
    assert c.hashcat_mode == 3200


def test_netntlmv2_has_hashcat_mode_5600() -> None:
    sample = (
        "alice::DOMAIN"
        ":1122334455667788"
        ":" + "a" * 32 + ":"
        + "0101000000000000" + "b" * 32
    )
    c = top(identify(sample))
    assert c.hashcat_mode == 5600


def test_argon2id_has_no_hashcat_mode() -> None:
    sample = "$argon2id$v=19$m=65536,t=2,p=1$c29tZXNhbHQ$hash"
    c = top(identify(sample))
    assert c.hashcat_mode is None


def test_every_algorithm_in_hashcat_modes_is_known() -> None:
    """Smoke test: every value in HASHCAT_MODES is a non-negative int."""
    for algorithm, mode in HASHCAT_MODES.items():
        assert isinstance(mode, int) and mode >= 0, (
            f"HASHCAT_MODES[{algorithm!r}] = {mode!r} is not a valid mode"
        )


# =============================================================================
# Challenge 2.3 — more "not a hash" shape hints
# =============================================================================


def test_https_url_is_not_a_hash() -> None:
    c = top(identify("https://example.com/login"))
    assert "URL" in c.algorithm
    assert c.confidence == "low"


def test_http_url_is_not_a_hash() -> None:
    c = top(identify("http://192.168.1.1/admin"))
    assert "URL" in c.algorithm
    assert c.confidence == "low"


def test_0x_ethereum_address_is_not_a_hash() -> None:
    sample = "0x742d35Cc6634C0532925a3b844Bc454e4438f44e"
    c = top(identify(sample))
    assert "0x" in c.algorithm
    assert c.confidence == "low"


def test_0x_short_is_not_flagged() -> None:
    # "0x1a" is only 4 chars — too short to be meaningful
    candidates = identify("0x1a")
    assert not any("0x" in c.algorithm for c in candidates)


def test_jwt_is_not_a_hash() -> None:
    sample = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    c = top(identify(sample))
    assert "JWT" in c.algorithm
    assert c.confidence == "low"


def test_base64_blob_with_plus_is_not_a_hash() -> None:
    c = top(identify("dGVzdCBoYXNo+dGVzdA=="))
    assert "Base64" in c.algorithm
    assert c.confidence == "low"


def test_base64_blob_with_slash_is_not_a_hash() -> None:
    c = top(identify("abc/def+ghij="))
    assert "Base64" in c.algorithm
    assert c.confidence == "low"


def test_bitcoin_address_is_base58() -> None:
    # Real Bitcoin mainnet P2PKH address
    sample = "1A1zP1eP5QGefi2DMPTfTL5SLmv7Divf"
    c = top(identify(sample))
    assert "Base58" in c.algorithm
    assert c.confidence == "low"


def test_ipfs_cidv0_is_base58() -> None:
    sample = "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG"
    c = top(identify(sample))
    assert "Base58" in c.algorithm
    assert c.confidence == "low"


def test_base32_totp_secret_is_detected() -> None:
    # 32-char base32 string — typical TOTP seed length
    sample = "JBSWY3DPEHPK3PXP" + "JBSWY3DPEHPK3PXP"
    c = top(identify(sample))
    assert "Base32" in c.algorithm
    assert c.confidence == "low"


def test_short_base58_string_is_not_flagged() -> None:
    # Fewer than _BASE58_MIN_LENGTH chars → not flagged as base58
    sample = "1Bitcoin"
    candidates = identify(sample)
    assert not any("Base58" in c.algorithm for c in candidates)


# =============================================================================
# Challenge 3.1 — _classify_field() split logic
# =============================================================================


def test_classify_field_identifies_hash() -> None:
    field_type, candidates = _classify_field(
        "5f4dcc3b5aa765d61d8327deb882cf99"
    )
    assert field_type == "hash"
    assert candidates and candidates[0].algorithm == "MD5"


def test_classify_field_identifies_username() -> None:
    field_type, candidates = _classify_field("alice")
    assert field_type == "username"
    assert candidates == []


def test_classify_field_identifies_empty() -> None:
    field_type, _ = _classify_field("")
    assert field_type == "empty"


def test_classify_field_identifies_number() -> None:
    field_type, _ = _classify_field("12345")
    assert field_type == "number"


def test_classify_field_bcrypt_is_hash() -> None:
    sample = "$2b$12$EixZaYVK1fsbw1ZfbX3OXePaWxn96p36WQoeG6Lruj3vjPGga31lW"
    field_type, candidates = _classify_field(sample)
    assert field_type == "hash"
    assert candidates and candidates[0].algorithm == "bcrypt"


# =============================================================================
# Challenge 3.3 — crack difficulty
# =============================================================================


def test_md5_crack_difficulty_is_trivial() -> None:
    c = top(identify("5f4dcc3b5aa765d61d8327deb882cf99"))
    assert c.crack_difficulty == "trivial"


def test_sha1_crack_difficulty_is_trivial() -> None:
    c = top(identify("5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8"))
    assert c.crack_difficulty == "trivial"


def test_sha512_crack_difficulty_is_trivial() -> None:
    c = top(identify("b" * 128))
    assert c.crack_difficulty == "trivial"


def test_argon2id_crack_difficulty_is_very_hard() -> None:
    sample = "$argon2id$v=19$m=65536,t=2,p=1$c29tZXNhbHQ$hash"
    c = top(identify(sample))
    assert c.crack_difficulty == "very_hard"


def test_bcrypt_cost4_difficulty_is_moderate() -> None:
    sample = "$2b$04$EixZaYVK1fsbw1ZfbX3OXePaWxn96p36WQoeG6Lruj3vjPGga31lW"
    c = top(identify(sample))
    assert c.crack_difficulty == "moderate"


def test_bcrypt_cost10_difficulty_is_hard() -> None:
    sample = "$2b$10$EixZaYVK1fsbw1ZfbX3OXePaWxn96p36WQoeG6Lruj3vjPGga31lW"
    c = top(identify(sample))
    assert c.crack_difficulty == "hard"


def test_bcrypt_cost12_difficulty_is_very_hard() -> None:
    sample = "$2b$12$EixZaYVK1fsbw1ZfbX3OXePaWxn96p36WQoeG6Lruj3vjPGga31lW"
    c = top(identify(sample))
    assert c.crack_difficulty == "very_hard"


def test_bcrypt_cost14_difficulty_is_very_hard() -> None:
    sample = "$2b$14$EixZaYVK1fsbw1ZfbX3OXePaWxn96p36WQoeG6Lruj3vjPGga31lW"
    c = top(identify(sample))
    assert c.crack_difficulty == "very_hard"


def test_bcrypt_crack_difficulty_helper_cost4() -> None:
    assert _bcrypt_crack_difficulty("$2b$04$somedata") == "moderate"


def test_bcrypt_crack_difficulty_helper_cost11() -> None:
    assert _bcrypt_crack_difficulty("$2b$11$somedata") == "hard"


def test_bcrypt_crack_difficulty_helper_cost12() -> None:
    assert _bcrypt_crack_difficulty("$2b$12$somedata") == "very_hard"


def test_not_a_hash_has_no_crack_difficulty() -> None:
    c = top(identify("https://example.com"))
    assert c.crack_difficulty is None


def test_every_algorithm_in_crack_difficulty_has_valid_value() -> None:
    valid = {"trivial", "moderate", "hard", "very_hard"}
    for algorithm, difficulty in CRACK_DIFFICULTY.items():
        assert difficulty in valid, (
            f"CRACK_DIFFICULTY[{algorithm!r}] = {difficulty!r} is not valid"
        )


# =============================================================================
# Edge cases and regression guards
# =============================================================================


def test_empty_string_returns_empty() -> None:
    assert identify("") == []


def test_whitespace_only_returns_empty() -> None:
    assert identify("   \t\n") == []


def test_whitespace_is_stripped_before_matching() -> None:
    c = top(identify("  5f4dcc3b5aa765d61d8327deb882cf99  "))
    assert c.algorithm == "MD5"


def test_generic_phc_fallback_fires_for_unknown_prefix() -> None:
    c = top(identify("$unknownalgo$v=1$somesalt$somehash"))
    assert "PHC string" in c.algorithm
    assert "unknownalgo" in c.algorithm
    assert c.confidence == "low"


def test_solaris_md5_not_caught_by_generic_phc() -> None:
    # $md5,salt$hash — the comma breaks the generic `$...$` check,
    # so it would return empty unless PREFIX_RULES handles it explicitly.
    c = top(identify("$md5,rounds=5000$salt$hash"))
    assert c.algorithm == "Solaris MD5 crypt"
    assert c.confidence == "high"


def test_hex_length_rules_covers_expected_lengths() -> None:
    """Sanity-check that key lengths are present in HEX_LENGTH_RULES."""
    for length in [16, 24, 32, 40, 48, 56, 64, 80, 96, 128]:
        assert length in HEX_LENGTH_RULES, (
            f"HEX_LENGTH_RULES is missing length {length}"
        )


def test_hashcandidate_is_immutable() -> None:
    c = top(identify("5f4dcc3b5aa765d61d8327deb882cf99"))
    with pytest.raises(Exception):
        c.algorithm = "tampered"  # type: ignore[misc]
