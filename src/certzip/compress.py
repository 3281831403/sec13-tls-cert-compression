"""Compressed certificate delivery for a TLS 1.3 endpoint.

The wire body is a single record with the algorithm name, the digest of the
uncompressed certificate, its exact length and the compressed payload written
as canonical (lowercase) hex.  The four outer fields are mandatory and every
field has to be in its canonical form; any malformed field stops the walk at
the parse stage.

Decompression must use the wrapper the named algorithm implies -- ``zlib``
carries the zlib stream header while ``deflate`` is a raw RFC 1951 stream, and
the two are never interchangeable.  The budget is a closed upper bound (an
output of exactly ``limit`` bytes passes), the stream must reach its end and
every input byte must be consumed, so bytes appended after the compressed
block are refused.

The digest covers every decompressed byte and is compared in full.  The cache
is addressed by algorithm and digest together; on a hit the cached bytes are
compared with the freshly decompressed result and a mismatch is rejected as
a cache conflict instead of publishing stale material.

The walk is parse, negotiate, inflate, digest, cache and emit.  A refusal
returns the prefix of stages that were reached -- including the stage where
the refusal happened -- clears the blob, digest and algorithm already
produced, and the same input always yields the same result.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import zlib

ERROR = "invalid compressed certificate"
STAGES = ("parse", "negotiate", "inflate", "digest", "cache", "emit")
ALGS = ("zlib", "deflate")
HEX_PATTERN = re.compile(r"[0-9a-f]+")
DIGITS_PATTERN = re.compile(r"[1-9][0-9]*")
MAX_WIRE = 131072
MAX_BLOB = 1 << 20
MAX_COUNT = 1 << 20


def _text(value, limit):
    try:
        text = str(value).encode("ascii").decode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError(ERROR) from exc
    if not 1 <= len(text) <= limit:
        raise ValueError(ERROR)
    return text


def _hex(value, limit):
    """Validate canonical lowercase hex of even length."""
    text = _text(value, limit)
    if len(text) % 2 or not HEX_PATTERN.fullmatch(text):
        raise ValueError(ERROR)
    return text


def parse_envelope(body):
    """Decode the compressed certificate record into its four fields."""
    text = _text(body, MAX_WIRE)
    parts = text.split("|")
    if len(parts) != 4:
        raise ValueError(ERROR)
    algorithm, declared, count, payload = parts
    if algorithm not in ALGS:
        raise ValueError(ERROR)
    digest = _hex(declared, 64)
    if len(digest) != 64:
        raise ValueError(ERROR)
    # Canonical decimal length: positive digits without leading zeroes.
    if not DIGITS_PATTERN.fullmatch(count):
        raise ValueError(ERROR)
    length = int(count)
    if length > MAX_COUNT:
        raise ValueError(ERROR)
    # No case folding or trimming: uppercase hex / stray whitespace are
    # non-canonical and must be rejected at the parse stage.
    payload_hex = _hex(payload, MAX_WIRE)
    return {
        "alg": algorithm,
        "digest": digest,
        "length": length,
        "payload": payload_hex,
    }


def negotiate(offered, preferred):
    """Pick the first name in the endpoint preference order both sides support.

    The client's listing order is irrelevant; ``preferred`` is the endpoint's
    own ordering and its first entry that is also offered wins.
    """
    result = {"state": "rejected", "reason": "", "algorithm": ""}
    if not isinstance(offered, (list, tuple)) or not isinstance(preferred, (list, tuple)):
        result["reason"] = "malformed_offer"
        return result
    if not offered:
        result["reason"] = "empty_offer"
        return result
    for item in offered:
        if not isinstance(item, str) or item not in ALGS:
            result["reason"] = "unknown_algorithm"
            return result
    if len(set(offered)) != len(offered):
        result["reason"] = "duplicate_offer"
        return result
    offered_set = set(offered)
    for name in preferred:
        if isinstance(name, str) and name in ALGS and name in offered_set:
            result.update(state="ok", algorithm=name)
            return result
    result["reason"] = "no_algorithm"
    return result


def decompress(algorithm, payload, limit):
    """Inflate the payload exactly once inside the configured budget.

    ``zlib`` uses the wrapped stream (window bits 15, header + adler
    trailer); ``deflate`` uses the raw stream (window bits -15).  The
    budget is a closed upper bound: ``len(output) == limit`` is accepted
    and anything larger is refused.  The stream must end cleanly and no
    input byte may remain after it.
    """
    text = _hex(payload, MAX_WIRE)
    if algorithm not in ALGS:
        raise ValueError(ERROR)
    if type(limit) is not int or not 0 < limit <= MAX_BLOB:
        raise ValueError(ERROR)
    wbits = 15 if algorithm == "zlib" else -15
    engine = zlib.decompressobj(wbits)
    try:
        # One extra byte of headroom lets us distinguish "exactly at the
        # bound" from "over the bound" without truncating a boundary input.
        blob = engine.decompress(bytes.fromhex(text), limit + 1)
    except zlib.error as exc:
        raise ValueError(ERROR) from exc
    if not engine.eof or engine.unused_data or engine.unconsumed_tail:
        raise ValueError(ERROR)
    if len(blob) > limit:
        raise ValueError(ERROR)
    return blob.hex()


def digest_of(blob):
    """Hash the decompressed certificate bytes."""
    text = _hex(blob, MAX_BLOB * 2)
    return hashlib.sha256(bytes.fromhex(text)).hexdigest()


def verify_digest(declared, blob):
    """Compare the full declared digest with the decompressed bytes."""
    text = _hex(declared, 64)
    if len(text) != 64:
        raise ValueError(ERROR)
    actual = digest_of(blob)
    if not hmac.compare_digest(text, actual):
        raise ValueError(ERROR)
    return {"state": "ok", "reason": "", "digest": actual}


def cache_key(algorithm, digest):
    """Address one cache entry by algorithm and the full digest together."""
    if algorithm not in ALGS:
        raise ValueError(ERROR)
    text = _hex(digest, 64)
    if len(text) != 64:
        raise ValueError(ERROR)
    return "%s:%s" % (algorithm, text)


def _reject(result, stage, reason):
    result["state"] = "rejected"
    result["stage"] = stage
    result["reason"] = reason
    # Stages already walked to, including the stage that refused.
    result["stages"] = list(STAGES[: STAGES.index(stage) + 1])
    # Drop everything the walk had produced so a rejection never publishes
    # partial bytes, a digest or an algorithm name.
    result["blob"] = ""
    result["digest"] = ""
    result["algorithm"] = ""
    result["cache"] = ""
    result["length"] = 0
    return result


def decompress_certificate(body, offered, preferred, limit, cache):
    """Walk parse, negotiate, inflate, digest, cache and emit."""
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "",
        "stages": [],
        "blob": "",
        "digest": "",
        "algorithm": "",
        "cache": "",
        "length": 0,
    }
    try:
        envelope = parse_envelope(body)
    except (TypeError, ValueError):
        return _reject(result, "parse", "malformed_envelope")
    picked = negotiate(offered, preferred)
    if picked["state"] != "ok":
        return _reject(result, "negotiate", picked["reason"])
    if picked["algorithm"] != envelope["alg"]:
        return _reject(result, "negotiate", "algorithm_mismatch")
    try:
        blob = decompress(envelope["alg"], envelope["payload"], limit)
    except (TypeError, ValueError):
        return _reject(result, "inflate", "bad_payload")
    if len(blob) // 2 != envelope["length"]:
        return _reject(result, "inflate", "length_mismatch")
    try:
        checked = verify_digest(envelope["digest"], blob)
    except (TypeError, ValueError):
        return _reject(result, "digest", "digest_mismatch")
    key = cache_key(envelope["alg"], checked["digest"])
    state = "miss"
    if isinstance(cache, dict) and key in cache:
        cached = cache[key]
        if isinstance(cached, (bytes, bytearray, memoryview)):
            cached_hex = bytes(cached).hex()
        else:
            cached_hex = cached
        # A cache hit is only usable when its bytes equal this run's
        # decompression result; otherwise it is a content conflict.
        if cached_hex != blob:
            return _reject(result, "cache", "cache_conflict")
        state = "hit"
    result.update(
        state="accepted",
        stage="emit",
        reason="",
        stages=list(STAGES),
        blob=blob,
        digest=checked["digest"],
        algorithm=envelope["alg"],
        cache=state,
        length=envelope["length"],
    )
    return result
