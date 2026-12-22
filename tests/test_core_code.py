from __future__ import annotations

import pytest

from crypto_finder.core.catalog import sha_constants
from crypto_finder.core.code import (Claim, ConstObs, FunctionFacts, Match, OpObs, analyze_functions, normalize,
                                     render_labels, score_function)
from crypto_finder.core.errors import ParseError, ScanCancelled
from crypto_finder.core.families import Level

C = sha_constants()
CHACHA = (0x61707865, 0x3320646E, 0x79622D32, 0x6B206574)


def facts(constants=(), ops=(), width=4, start=0x1000, name="f"):
    return FunctionFacts.create(start, name, [(v, width, start + 4 * i) for i, v in enumerate(constants)], ops)


def claims(catalog, constants=(), ops=(), width=4):
    finding = score_function(facts(constants, ops, width), catalog)
    return [] if finding is None else [(c.label, c.level) for c in finding.claims]


def test_function_facts_validation_and_caps():
    made = FunctionFacts.create(0x10, "f", [ConstObs(-1, 4, 0), (0x5A827999, 4, 4), (0x5A827999, 4, 8), (7, 16, 9),
                                             (1, 3, 0)], [OpObs("ror", 2, 4), ("rol", 0, 4), ("shr", 1, 4),
                                                          ("rol", 70, 8), ("xor", 3, 4), ("shr", 1, 4)])
    assert [(c.value, c.width) for c in made.constants] == [(0xFFFFFFFF, 4), (0x5A827999, 4)]
    assert made.ops == (OpObs("rol", 30, 4), OpObs("shr", 1, 4))
    capped = FunctionFacts.create(0, "g", [(i + 0x10000, 4, 0) for i in range(10)], [], max_constants=4)
    assert len(capped.constants) == 4 and capped.dropped == 6
    assert capped.ops_dropped == 0
    assert len(FunctionFacts.create(0, "x" * 10_000, [], []).name) == 512
    for bad in (dict(start=-1), dict(start="1"), dict(name=None), dict(constants=[(1, 4)]), dict(constants=["x"]),
                dict(constants=[("1", 4, 0)]), dict(constants=[(1, True, 0)]), dict(ops=[(1, 2, 4)]),
                dict(ops=["rol"]), dict(ops=[("rol", "2", 4)])):
        args = dict(start=0, name="f", constants=[], ops=[])
        args.update(bad)
        with pytest.raises(ParseError):
            FunctionFacts.create(**args)


def test_caps_count_each_distinct_lost_item_once():
    """A dropped constant or operation that repeats is one lost item, not one per occurrence."""
    constants = [(0x10000 + i, 4, 0) for i in range(4)] + [(0x20000, 4, 8)] * 50 + [(0x30000, 4, 9)] * 3
    ops = [("rol", 1, 4), ("rol", 2, 4)] + [("rol", 3, 4)] * 40 + [("ror", 28, 4), ("rol", 4, 4)] + [("shl", 4, 4)] * 5
    made = FunctionFacts.create(0, "big", constants, ops, max_constants=4, max_ops=2)
    assert len(made.constants) == 4 and made.dropped == 2
    assert made.ops == (OpObs("rol", 1, 4), OpObs("rol", 2, 4))
    assert made.ops_dropped == 3  # rol 3, rol 4 (also written as ror 28) and shl 4, each counted once


def test_normalize():
    assert normalize(-0x61C88647, 4) == (0x9E3779B9,)
    assert normalize(0xFFFFFFFF9E3779B9, 8) == (0xFFFFFFFF9E3779B9, 0x9E3779B9)
    assert normalize(0x00000000_9E3779B9, 8) == (0x9E3779B9,)
    assert normalize(0xFFFFFFFF1E3779B9, 8) == (0xFFFFFFFF1E3779B9,)


def test_levels_follow_the_thresholds(catalog):
    assert claims(catalog, C["MD5_T"][:3]) == [("MD5", Level.LOW)]
    assert claims(catalog, C["MD5_T"][:4]) == [("MD5", Level.MEDIUM)]
    assert claims(catalog, C["MD5_T"][:16]) == [("MD5", Level.MEDIUM)]  # T10 = 0xffff5bb1 is a small negative number
    assert claims(catalog, C["MD5_T"][:17]) == [("MD5", Level.HIGH)]
    assert claims(catalog, C["MD5_T"][:4], [("rol", 7, 4), ("rol", 12, 4), ("rol", 17, 4), ("rol", 22, 4)]) == \
        [("MD5", Level.HIGH)]
    assert claims(catalog, [0x9908B0DF, 0x9D2C5680]) == [("MT19937", Level.MEDIUM)]
    assert claims(catalog, [0x9908B0DF, 0x9D2C5680, 0xEFC60000]) == [("MT19937", Level.HIGH)]
    assert claims(catalog, [0x1234]) == [] and claims(catalog, []) == []


def test_ambiguity_groups_and_dominance(catalog):
    assert claims(catalog, C["MD_IV"]) == [("MD4/MD5/SHA-1/RIPEMD-160", Level.MEDIUM)]
    assert claims(catalog, C["MD_IV"] + C["MD5_T"][:8]) == [("MD5", Level.MEDIUM)]
    assert claims(catalog, C["SHA1_IV"]) == [("SHA-1/RIPEMD-160", Level.MEDIUM)]
    assert claims(catalog, C["SHA256_IV"]) == [("SHA-256/BLAKE2s", Level.MEDIUM)]
    assert claims(catalog, C["SHA256_IV"] + C["SHA256_K"][:4]) == [("SHA-256", Level.MEDIUM)]
    assert claims(catalog, C["SHA256_IV"] + C["SHA256_K"][:8]) == [("SHA-256", Level.HIGH)]
    assert claims(catalog, C["SHA256_IV"] + (C["SHA256_IV"][0] ^ 0x01010020,)) == [("BLAKE2s", Level.HIGH)]
    finding = score_function(facts(C["SHA256_IV"] + C["SHA256_K"][:4]), catalog)
    assert "blake2s" in finding.dominated


def test_split_halves_need_both_halves_in_either_order(catalog):
    k = C["SHA512_K"][:8]
    halves = [x for v in k for x in (v >> 32, v & 0xFFFFFFFF)]
    assert claims(catalog, halves) == [("SHA-512", Level.MEDIUM)]
    assert claims(catalog, list(reversed(halves))) == [("SHA-512", Level.MEDIUM)]
    assert claims(catalog, [v >> 32 for v in k]) == [("SHA-256", Level.MEDIUM)]  # SHA-512 K high halves = SHA-256 K
    assert claims(catalog, k, width=8) == [("SHA-512", Level.MEDIUM)]


def test_negated_and_byteswapped_variants(catalog):
    assert claims(catalog, [0x61C88647], [("shl", 4, 4), ("shr", 5, 4)]) == [("TEA", Level.MEDIUM)]
    swapped = [int.from_bytes(v.to_bytes(4, "little"), "big") for v in C["SHA1_K"]]
    assert claims(catalog, swapped) == [("SHA-1", Level.MEDIUM)]
    labels = render_labels(score_function(facts([0x61C88647], [("shl", 4, 4), ("shr", 5, 4)]), catalog))
    assert labels == {(4, 0x61C88647): "-TEA_DELTA"}


def test_fingerprints(catalog):
    chacha_ops = [("rol", 16, 4), ("rol", 12, 4), ("rol", 8, 4), ("rol", 7, 4)]
    assert claims(catalog, CHACHA, chacha_ops) == [("ChaCha20", Level.HIGH)]
    assert claims(catalog, CHACHA, [("rol", 7, 4), ("rol", 9, 4), ("rol", 13, 4), ("ror", 14, 4)]) == \
        [("Salsa20", Level.HIGH)]
    assert claims(catalog, CHACHA) == [("ChaCha20/Salsa20", Level.MEDIUM)]
    assert claims(catalog, [], chacha_ops) == [("ChaCha20", Level.LOW)]  # fingerprints alone stay low
    assert claims(catalog, [], [("shr", 1, 4)]) == []  # too generic to stand alone
    assert claims(catalog, [0xEDB88320], [("shr", 1, 4)]) == [("CRC-32", Level.MEDIUM)]
    assert claims(catalog, [0xEDB88320]) == [("CRC-32", Level.LOW)]


def test_blake256_constants_are_not_reported_as_blowfish(catalog):
    """BLAKE-256's 16 constants are Blowfish P[0..15] (pi digits); only P[16], P[17] or the rotations decide."""
    pi_words = _pi_words(18)
    blake_ops = [("ror", 16, 4), ("ror", 12, 4), ("ror", 8, 4), ("ror", 7, 4)]
    assert claims(catalog, pi_words[:16], blake_ops) == [("BLAKE-256", Level.HIGH)]
    assert claims(catalog, pi_words[:16]) == [("BLAKE-256/Blowfish", Level.HIGH)]  # undecided: both are named
    assert claims(catalog, pi_words) == [("Blowfish", Level.HIGH)]
    assert claims(catalog, pi_words[:8], blake_ops) == [("BLAKE-256", Level.HIGH)]


def _pi_words(count):
    from crypto_finder.core.catalog import _blowfish_words

    return _blowfish_words()[:count]


def test_tea_family_disambiguation(catalog):
    delta = 0x9E3779B9
    assert claims(catalog, [delta]) == [("TEA/XTEA/XXTEA/RC5/RC6", Level.LOW)]
    assert claims(catalog, [delta, 0xC6EF3720], [("shl", 4, 4), ("shr", 5, 4)]) == [("TEA", Level.HIGH)]
    assert claims(catalog, [delta], [("shl", 4, 4), ("shr", 5, 4), ("shr", 11, 4)]) == [("XTEA", Level.MEDIUM)]
    assert claims(catalog, [delta], [("shl", 4, 4), ("shr", 5, 4), ("shl", 2, 4), ("shr", 3, 4)]) == \
        [("XXTEA", Level.MEDIUM)]
    assert claims(catalog, [0xB7E15163, delta]) == [("RC5/RC6", Level.MEDIUM)]
    assert claims(catalog, [0xB7E15163, delta], [("rol", 5, 4)]) == [("RC6", Level.HIGH)]
    assert claims(catalog, [delta], [("rol", 5, 4)]) == [("TEA/XTEA/XXTEA/RC5/RC6", Level.LOW)]


def test_render_labels_only_for_winning_claims_at_the_level(catalog):
    finding = score_function(facts(C["SHA1_K"] + (0x9E3779B9,), [("rol", 5, 4), ("rol", 30, 4)]), catalog)
    assert {c.label for c in finding.claims} == {"SHA-1", "TEA/XTEA/XXTEA/RC5/RC6"}
    medium = render_labels(finding, Level.MEDIUM)
    assert medium == {(4, v): f"SHA1_K{i}" for i, v in enumerate(C["SHA1_K"])}
    assert render_labels(finding)[(4, 0x9E3779B9)] == "TEA_DELTA_XTEA_DELTA_XXTEA_DELTA_RC5_Q32_RC6_Q32"
    assert finding.level == Level.HIGH


def test_claims_restrict_and_match_labels():
    match = Match(1, 4, (("sha256", "SHA256_IV0"), ("blake2s", "BLAKE2S_IV0")))
    assert match.label == "SHA256_BLAKE2S_IV0" and match.only(["sha256"]).label == "SHA256_IV0"
    assert match.only(["md5"]) is None
    claim = Claim(("sha256", "blake2s"), Level.MEDIUM, (("sha256", "SHA256_IV0"), ("blake2s", "BLAKE2S_IV0")), (),
                  (), (match,))
    assert claim.ambiguous and claim.label == "SHA-256/BLAKE2s" and claim.constants == ("BLAKE2S_IV0", "SHA256_IV0")
    resolved = claim.restricted(("sha256",))
    assert not resolved.ambiguous and resolved.constants == ("SHA256_IV0",) and resolved.matches[0].label == "SHA256_IV0"


def test_analyze_functions_progress_cancellation_and_types(catalog):
    items = [facts(C["SHA1_K"], start=0x1000 + 16 * i) for i in range(300)] + [facts([0x1234])]
    seen = []
    found = analyze_functions(items, catalog, progress=seen.append)
    assert len(found) == 300 and seen == [256]
    with pytest.raises(ScanCancelled):
        analyze_functions(items, catalog, should_cancel=lambda: True)
    with pytest.raises(TypeError):
        score_function("facts", catalog)  # type: ignore[arg-type]
