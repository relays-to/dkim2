import base64
import binascii
import hashlib
from collections.abc import Mapping
from typing import Any

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa, utils

try:
    from cryptography.hazmat.primitives.asymmetric import mldsa
except ImportError:
    mldsa = None

from .dns import get_txt_records, lookup_txt_records
from .exceptions import KeyFormatError, KeyRecordError, ParameterError
from .taglist import decode_base64, parse_tag_list, strip_fws

MIN_RSA_BITS = 3072
REQUIRED_RSA_EXPONENT = 65537
MLDSA_CONTEXT = b"DKIM2"
SIGNATURE_ALGORITHMS = {
    "rsa-sha256": "rsa",
    "mldsa44": "mldsa44",
}
WEAK_SIGNATURE_ALGORITHMS = {"rsa-sha1", "rsa-md5"}
WEAK_HASH_ALGORITHMS = {"sha1", "md5", "md4", "md2", "sha0"}
SUPPORTED_HASH_ALGORITHMS = ("sha512",)
KEY_TYPES = ("rsa", "mldsa44")
_WSP = " \t\r\n"


def classify_hash_algorithm(algorithm: str) -> str:
    if algorithm in SUPPORTED_HASH_ALGORITHMS:
        return "ok"
    if algorithm in WEAK_HASH_ALGORITHMS:
        return "insecure"
    return "unknown"


def classify_signature_algorithm(algorithm: str) -> str:
    if algorithm in SIGNATURE_ALGORITHMS:
        return "ok"
    if algorithm in WEAK_SIGNATURE_ALGORITHMS or "sha1" in algorithm.lower():
        return "insecure"
    return "unknown"


def first_tag_v(txt: str) -> str | None:
    first = txt.partition(";")[0]
    name, separator, value = first.partition("=")
    if not separator or name.strip(_WSP) != "v":
        return None
    return value.strip(_WSP)


def parse_key_record(txt: str) -> dict[str, str] | None:
    try:
        tags = parse_tag_list(txt, lowercase_tags=False)
    except ValueError:
        return None
    if "v" in tags and (next(iter(tags)) != "v" or tags["v"] != "DKIM1"):
        return None
    return tags


def parse_public_key_record(
    txt: str, *, min_bits: int = MIN_RSA_BITS
) -> tuple[Any, int, str]:
    tags = parse_key_record(txt)
    if tags is None or "p" not in tags:
        raise KeyRecordError("has a syntax error")
    encoded = strip_fws(tags["p"])
    if encoded == "":
        raise KeyRecordError("has been revoked")
    key_type = tags.get("k", "rsa")
    if key_type not in KEY_TYPES:
        raise KeyRecordError("algorithm mismatch")
    try:
        raw = decode_base64(encoded, allow_fws=True, require_nonempty=True)
    except ValueError as exc:
        raise KeyRecordError("has a syntax error") from exc
    if key_type == "mldsa44":
        if mldsa is None:
            raise KeyRecordError("is unavailable")
        if len(raw) != 1312:
            raise KeyRecordError("is malformed")
        try:
            key = mldsa.MLDSA44PublicKey.from_public_bytes(raw)
        except ValueError as exc:
            raise KeyRecordError("is malformed") from exc
        return key, 1312 * 8, "mldsa44"
    try:
        key = serialization.load_der_public_key(raw)
    except (ValueError, TypeError, UnsupportedAlgorithm) as exc:
        raise KeyRecordError("is malformed") from exc
    if not isinstance(key, rsa.RSAPublicKey):
        raise KeyRecordError("is malformed")
    if key.key_size < max(min_bits, MIN_RSA_BITS):
        raise KeyRecordError("too short")
    if key.public_numbers().e != REQUIRED_RSA_EXPONENT:
        raise KeyRecordError("is malformed")
    return key, key.key_size, "rsa"


def evaluate_pk(
    name: object, record: bytes | str | None, *, min_bits: int = MIN_RSA_BITS
) -> tuple[Any, int, bytes, bool]:
    if not record:
        raise KeyFormatError(f"missing public key: {name}")
    if isinstance(record, bytes):
        try:
            text = record.decode("ascii")
        except UnicodeDecodeError as exc:
            raise KeyFormatError("public key record is not ASCII") from exc
    else:
        text = record
    try:
        key, keysize, key_type = parse_public_key_record(text, min_bits=min_bits)
    except KeyRecordError as exc:
        raise KeyFormatError(str(exc)) from exc
    return key, keysize, key_type.encode("ascii"), False


def _filter_key_records(records: list[bytes]) -> list[bytes]:
    return [
        record
        for record in records
        if first_tag_v(record.decode("latin-1")) in (None, "DKIM1")
    ]


def _single_key_record(records: list[bytes]) -> bytes | None:
    filtered = _filter_key_records(records)
    if not filtered:
        return None
    if len(filtered) > 1:
        raise KeyRecordError("has multiple records")
    return filtered[0]


def fetch_public_key(
    domain: str,
    selector: str,
    dnsfunc: object,
    timeout: float = 5,
    *,
    min_bits: int = MIN_RSA_BITS,
) -> tuple[Any, int, str]:
    name = f"{selector}._domainkey.{domain}".rstrip(".") + "."
    records = lookup_txt_records(dnsfunc, name.encode("ascii"), timeout)
    record = _single_key_record(records)
    if record is None:
        raise KeyError(f"No key record for {selector}._domainkey.{domain}")
    return parse_public_key_record(record.decode("latin-1"), min_bits=min_bits)


def _dns_json_records(
    dns_data: Mapping[str, object], domain: str, label: str
) -> list[bytes]:
    domain_entries = dns_data.get(domain)
    if not domain_entries:
        return []
    if not isinstance(domain_entries, Mapping):
        raise TypeError("DNS JSON domain entry must be a mapping")
    entries = domain_entries.get(label)
    if not entries:
        return []
    if not isinstance(entries, (list, tuple)):
        raise TypeError("DNS JSON label entry must be a sequence")
    records: list[bytes] = []
    for entry in entries:
        if not isinstance(entry, (list, tuple)) or len(entry) != 2:
            raise TypeError("DNS JSON record must be a [type, value] pair")
        entry_type, value = entry
        if str(entry_type).lower() != "txt":
            continue
        if isinstance(value, str):
            records.append(value.encode("latin-1"))
        elif isinstance(value, bytes):
            records.append(value)
        elif isinstance(value, (list, tuple)):
            records.append(
                b"".join(
                    part if isinstance(part, bytes) else str(part).encode("latin-1")
                    for part in value
                )
            )
        else:
            raise TypeError("DNS JSON TXT value must be a string or sequence")
    return records


def lookup_public_key(
    domain: str,
    selector: str,
    dns_source: object,
    timeout: float = 5,
    *,
    min_bits: int = MIN_RSA_BITS,
) -> tuple[Any, str]:
    domain_name = domain.rstrip(".")
    selector_name = selector.rstrip(".")
    if callable(dns_source):
        key, _keysize, key_type = fetch_public_key(
            domain_name, selector_name, dns_source, timeout, min_bits=min_bits
        )
        return key, key_type
    if hasattr(dns_source, "txt_records"):
        query = f"{selector_name}._domainkey.{domain_name}."
        records = list(dns_source.txt_records(query))
    elif isinstance(dns_source, dict):
        records = _dns_json_records(
            dns_source, domain_name, f"{selector_name}._domainkey"
        )
    else:
        raise TypeError("unsupported DNS source")
    record = _single_key_record(records)
    if record is None:
        raise KeyError(f"No key record for {selector}._domainkey.{domain}")
    key, _keysize, key_type = parse_public_key_record(
        record.decode("latin-1"), min_bits=min_bits
    )
    return key, key_type


def load_pk_from_dns(
    name: bytes | str,
    dnsfunc: object = None,
    timeout: float = 5,
    *,
    min_bits: int = MIN_RSA_BITS,
) -> tuple[Any, int, bytes, bool]:
    resolver = get_txt_records if dnsfunc is None else dnsfunc
    name_bytes = name.encode("ascii") if isinstance(name, str) else name
    records = lookup_txt_records(resolver, name_bytes, timeout)
    try:
        record = _single_key_record(records)
    except KeyRecordError as exc:
        raise KeyFormatError(exc.what) from exc
    if record is None:
        raise KeyFormatError("missing public key")
    return evaluate_pk(name, record, min_bits=min_bits)


def _validate_rsa_private_key(key: rsa.RSAPrivateKey) -> tuple[Any, str]:
    if key.key_size < MIN_RSA_BITS:
        raise KeyFormatError("RSA key must be at least 3072 bits")
    if key.public_key().public_numbers().e != REQUIRED_RSA_EXPONENT:
        raise KeyFormatError("RSA public exponent must be 65537")
    return key, "rsa-sha256"


def load_private_key(
    data: object, algorithm_hint: str | None = None
) -> tuple[Any, str]:
    if algorithm_hint is not None and algorithm_hint not in SIGNATURE_ALGORITHMS:
        raise ParameterError(f"unsupported signature algorithm: {algorithm_hint}")
    raw: bytes | None = None
    if isinstance(data, (bytes, bytearray, str)):
        raw = data.encode("utf-8") if isinstance(data, str) else bytes(data)
        try:
            if b"-----BEGIN" in raw:
                loaded = serialization.load_pem_private_key(raw, password=None)
            else:
                loaded = serialization.load_der_private_key(raw, password=None)
        except (ValueError, TypeError, UnsupportedAlgorithm):
            loaded = None
    else:
        loaded = data
    if isinstance(loaded, rsa.RSAPrivateKey):
        return _validate_rsa_private_key(loaded)
    if mldsa is not None and isinstance(loaded, mldsa.MLDSA44PrivateKey):
        return loaded, "mldsa44"
    if loaded is not None:
        raise KeyFormatError("could not load private key")
    seed: bytes | None = None
    if raw is not None and len(raw) == 32:
        seed = raw
    elif raw is not None:
        try:
            seed = base64.b64decode(strip_fws(raw.decode("ascii")), validate=True)
        except (ValueError, UnicodeDecodeError, binascii.Error):
            seed = None
    if seed is None or len(seed) != 32:
        raise KeyFormatError("could not load private key")
    if algorithm_hint == "rsa-sha256":
        raise KeyFormatError("RSA private key must be PEM or DER")
    if algorithm_hint == "mldsa44":
        if mldsa is None:
            raise KeyFormatError("ML-DSA-44 is not available")
        return mldsa.MLDSA44PrivateKey.from_seed_bytes(seed), "mldsa44"
    raise KeyFormatError("could not load private key")


def _rsa_sha256_parameters(data: bytes) -> tuple[bytes, Any, Any]:
    return (
        hashlib.sha256(data).digest(),
        padding.PKCS1v15(),
        utils.Prehashed(hashes.SHA256()),
    )


def sign_data(private_key: Any, algorithm: str, data: bytes) -> bytes:
    if algorithm == "rsa-sha256":
        return private_key.sign(*_rsa_sha256_parameters(data))
    if algorithm == "mldsa44":
        return private_key.sign(data, context=MLDSA_CONTEXT)
    raise ParameterError(f"unsupported signature algorithm: {algorithm}")


def verify_data(
    public_key: Any, algorithm: str, data: bytes, signature: bytes
) -> bool:
    try:
        if algorithm == "rsa-sha256":
            public_key.verify(signature, *_rsa_sha256_parameters(data))
            return True
        if algorithm == "mldsa44":
            public_key.verify(signature, data, context=MLDSA_CONTEXT)
            return True
    except (InvalidSignature, ValueError, TypeError):
        return False
    return False


__all__ = [
    "KeyFormatError",
    "KeyRecordError",
    "MIN_RSA_BITS",
    "MLDSA_CONTEXT",
    "SIGNATURE_ALGORITHMS",
    "classify_hash_algorithm",
    "classify_signature_algorithm",
    "evaluate_pk",
    "fetch_public_key",
    "first_tag_v",
    "load_pk_from_dns",
    "load_private_key",
    "lookup_public_key",
    "parse_key_record",
    "parse_public_key_record",
    "sign_data",
    "verify_data",
]
