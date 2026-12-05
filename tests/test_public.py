"""Public smoke tests for compressed certificate delivery."""

from __future__ import annotations

import hashlib
import zlib

import pytest

from certzip import (
    STAGES,
    cache_key,
    decompress,
    decompress_certificate,
    digest_of,
    negotiate,
    parse_envelope,
    verify_digest,
)

CERT = (b"certificate-body-for-the-client-" * 12)[:344]
DIGEST = hashlib.sha256(CERT).hexdigest()


def zpack(data: bytes) -> str:
    return zlib.compress(data, 9).hex()


def dpack(data: bytes) -> str:
    engine = zlib.compressobj(9, zlib.DEFLATED, -15)
    return (engine.compress(data) + engine.flush()).hex()


BODY = "zlib|%s|%d|%s" % (DIGEST, len(CERT), zpack(CERT))


def test_envelope_fields_are_canonical() -> None:
    envelope = parse_envelope(BODY)
    assert envelope["alg"] == "zlib"
    assert envelope["digest"] == DIGEST
    assert envelope["length"] == len(CERT)
    assert envelope["payload"] == zpack(CERT)
    for broken in (
        BODY.replace(zpack(CERT), zpack(CERT).upper()),
        BODY.replace("|%d|" % len(CERT), "|007|"),
        BODY.replace("|%d|" % len(CERT), "|0|"),
        BODY.replace(DIGEST, DIGEST[:63]),
        BODY.replace(DIGEST, DIGEST.upper()),
        BODY + "|extra",
        BODY.replace(zpack(CERT), zpack(CERT) + "a"),
        BODY.replace("zlib|", "brotli|"),
    ):
        with pytest.raises(ValueError):
            parse_envelope(broken)


def test_negotiation_follows_endpoint_preference() -> None:
    assert negotiate(["deflate", "zlib"], ["zlib", "deflate"])["algorithm"] == "zlib"
    assert negotiate(["deflate", "zlib"], ["deflate", "zlib"])["algorithm"] == "deflate"
    assert negotiate(["zlib"], ["deflate"])["reason"] == "no_algorithm"
    assert negotiate([], ["zlib"])["reason"] == "empty_offer"
    assert negotiate(["zlib", "zlib"], ["zlib"])["reason"] == "duplicate_offer"
    assert negotiate(["br"], ["zlib"])["reason"] == "unknown_algorithm"
    swapped = "deflate|%s|%d|%s" % (DIGEST, len(CERT), dpack(CERT))
    assert decompress_certificate(swapped, ["deflate", "zlib"], ["zlib", "deflate"], 4096,
                                  {})["stage"] == "negotiate"


def test_inflation_respects_wrapper_budget_and_trailing_bytes() -> None:
    assert decompress("zlib", zpack(CERT), 4096) == CERT.hex()
    assert decompress("deflate", dpack(CERT), 4096) == CERT.hex()
    assert decompress("zlib", zpack(CERT), len(CERT)) == CERT.hex()
    with pytest.raises(ValueError):
        decompress("zlib", zpack(CERT), len(CERT) - 1)
    with pytest.raises(ValueError):
        decompress("zlib", dpack(CERT), 4096)
    with pytest.raises(ValueError):
        decompress("deflate", zpack(CERT), 4096)
    with pytest.raises(ValueError):
        decompress("zlib", zpack(CERT) + "00", 4096)
    with pytest.raises(ValueError):
        decompress("zlib", zpack(CERT)[:-6], 4096)
    with pytest.raises(ValueError):
        decompress("zlib", zpack(CERT), 0)
    with pytest.raises(ValueError):
        decompress("brotli", zpack(CERT), 4096)


def test_digest_and_cache_keys_are_content_addressed() -> None:
    blob = CERT.hex()
    assert digest_of(blob) == DIGEST
    assert verify_digest(DIGEST, blob)["digest"] == DIGEST
    with pytest.raises(ValueError):
        verify_digest(DIGEST[:32] + "0" * 32, blob)
    with pytest.raises(ValueError):
        verify_digest(DIGEST[:32], blob)
    other = digest_of((CERT + b"x").hex())
    assert cache_key("zlib", DIGEST) != cache_key("zlib", other)
    assert cache_key("zlib", DIGEST) == cache_key("zlib", DIGEST)
    assert cache_key("deflate", DIGEST) != cache_key("zlib", DIGEST)
    with pytest.raises(ValueError):
        cache_key("brotli", DIGEST)


def test_delivery_walks_every_stage_and_rejects_poisoned_cache() -> None:
    accepted = decompress_certificate(BODY, ["zlib"], ["zlib"], 4096, {})
    assert accepted["state"] == "accepted"
    assert accepted["stage"] == "emit"
    assert accepted["stages"] == list(STAGES)
    assert accepted["blob"] == CERT.hex()
    assert accepted["digest"] == DIGEST
    assert accepted["algorithm"] == "zlib"
    assert accepted["cache"] == "miss"
    warm = {cache_key("zlib", DIGEST): CERT.hex()}
    assert decompress_certificate(BODY, ["zlib"], ["zlib"], 4096, warm)["cache"] == "hit"
    poisoned = {cache_key("zlib", DIGEST): (CERT + b"x").hex()}
    conflict = decompress_certificate(BODY, ["zlib"], ["zlib"], 4096, poisoned)
    assert conflict["stage"] == "cache"
    assert conflict["reason"] == "cache_conflict"
    assert conflict["stages"] == ["parse", "negotiate", "inflate", "digest", "cache"]
    assert conflict["blob"] == ""
    assert decompress_certificate("nonsense", ["zlib"], ["zlib"], 4096, {})["stages"] == ["parse"]
    tight = decompress_certificate(BODY, ["zlib"], ["zlib"], len(CERT) - 1, {})
    assert tight["stage"] == "inflate"
    assert tight["stages"] == ["parse", "negotiate", "inflate"]
    wrong = BODY.replace(DIGEST, "0" * 64)
    assert decompress_certificate(wrong, ["zlib"], ["zlib"], 4096, {})["stage"] == "digest"