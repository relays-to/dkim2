import base64
import binascii
import hashlib
from collections.abc import Iterable, Mapping
from enum import StrEnum
from typing import Any

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa, utils

try:
    from cryptography.hazmat.primitives.asymmetric import mldsa
except ImportError:
    mldsa = None

from .dns import (
    TxtRecord,
    get_txt_records as fetch_txt_records,
    lookup_txt_records,
)
from .exceptions import (
    DnsTypeError,
    KeyFormatError,
    KeyRecordError,
    KeyRecordNotFoundError,
    KeyValueError,
    ParameterError,
)
from .taglist import TagList


class AlgorithmStatus(StrEnum):
    OK = "ok"
    INSECURE = "insecure"
    UNKNOWN = "unknown"


class SignatureAlgorithm(StrEnum):
    RSA_SHA256 = "rsa-sha256"
    MLDSA44 = "mldsa44"


class HashAlgorithm(StrEnum):
    SHA512 = "sha512"


class KeyType(StrEnum):
    RSA = "rsa"
    MLDSA44 = "mldsa44"


class KeyPolicy:
    MIN_RSA_BITS = 3072
    REQUIRED_RSA_EXPONENT = 65537
    MLDSA_CONTEXT = b"DKIM2"
    SIGNATURE_ALGORITHMS = {
        SignatureAlgorithm.RSA_SHA256: KeyType.RSA,
        SignatureAlgorithm.MLDSA44: KeyType.MLDSA44,
    }
    WEAK_SIGNATURE_ALGORITHMS = {"rsa-sha1", "rsa-md5"}
    WEAK_HASH_ALGORITHMS = {"sha1", "md5", "md4", "md2", "sha0"}
    SUPPORTED_HASH_ALGORITHMS = (HashAlgorithm.SHA512,)
    KEY_TYPES = (KeyType.RSA, KeyType.MLDSA44)

    @classmethod
    def classify_hash(cls, algorithm: str) -> AlgorithmStatus:
        match algorithm:
            case _ if algorithm in cls.SUPPORTED_HASH_ALGORITHMS:
                return AlgorithmStatus.OK
            case _ if algorithm in cls.WEAK_HASH_ALGORITHMS:
                return AlgorithmStatus.INSECURE
            case _:
                return AlgorithmStatus.UNKNOWN

    @classmethod
    def classify_signature(cls, algorithm: str) -> AlgorithmStatus:
        match algorithm:
            case _ if algorithm in cls.SIGNATURE_ALGORITHMS:
                return AlgorithmStatus.OK
            case _ if (
                algorithm in cls.WEAK_SIGNATURE_ALGORITHMS
                or "sha1" in algorithm.lower()
            ):
                return AlgorithmStatus.INSECURE
            case _:
                return AlgorithmStatus.UNKNOWN


class KeyRecord:
    WHITESPACE = " \t\r\n"

    @classmethod
    def get_version(cls, txt: str) -> str | None:
        first = txt.partition(";")[0]
        name, separator, value = first.partition("=")
        if not separator or name.strip(cls.WHITESPACE) != "v":
            return None
        return value.strip(cls.WHITESPACE)

    @classmethod
    def parse(cls, txt: str) -> dict[str, str]:
        try:
            tags = TagList.parse(txt, lowercase_tags=False)
        except ValueError as exc:
            raise KeyValueError(KeyValueError.INVALID_KEY_RECORD) from exc
        if "v" in tags and (next(iter(tags)) != "v" or tags["v"] != "DKIM1"):
            raise KeyValueError(KeyValueError.INVALID_KEY_RECORD_VERSION)
        return tags

    @classmethod
    def get_encoded_public_key(cls, tags: dict[str, str]) -> tuple[bytes, KeyType]:
        if "p" not in tags:
            raise KeyRecordError(KeyRecordError.HAS_SYNTAX_ERROR)
        encoded = TagList.strip_fws(tags["p"])
        if encoded == "":
            raise KeyRecordError(KeyRecordError.HAS_BEEN_REVOKED)
        key_type = tags.get("k", KeyType.RSA)
        if key_type not in KeyPolicy.KEY_TYPES:
            raise KeyRecordError(KeyRecordError.ALGORITHM_MISMATCH)
        try:
            raw = TagList.decode_base64(encoded, allow_fws=True, require_nonempty=True)
        except ValueError as exc:
            raise KeyRecordError(KeyRecordError.HAS_SYNTAX_ERROR) from exc
        return raw, key_type

    @classmethod
    def load_mldsa_public_key(cls, raw: bytes) -> tuple[Any, int, KeyType]:
        if mldsa is None:
            raise KeyRecordError(KeyRecordError.IS_UNAVAILABLE)
        if len(raw) != 1312:
            raise KeyRecordError(KeyRecordError.IS_MALFORMED)
        try:
            key = mldsa.MLDSA44PublicKey.from_public_bytes(raw)
        except ValueError as exc:
            raise KeyRecordError(KeyRecordError.IS_MALFORMED) from exc
        return key, 1312 * 8, KeyType.MLDSA44

    @classmethod
    def load_rsa_public_key(cls, raw: bytes, min_bits: int) -> tuple[Any, int, KeyType]:
        try:
            key = serialization.load_der_public_key(raw)
        except (ValueError, TypeError, UnsupportedAlgorithm) as exc:
            raise KeyRecordError(KeyRecordError.IS_MALFORMED) from exc
        if not isinstance(key, rsa.RSAPublicKey):
            raise KeyRecordError(KeyRecordError.IS_MALFORMED)
        if key.key_size < max(min_bits, KeyPolicy.MIN_RSA_BITS):
            raise KeyRecordError(KeyRecordError.TOO_SHORT)
        if key.public_numbers().e != KeyPolicy.REQUIRED_RSA_EXPONENT:
            raise KeyRecordError(KeyRecordError.IS_MALFORMED)
        return key, key.key_size, KeyType.RSA

    @classmethod
    def parse_public(
        cls, txt: str, *, min_bits: int = KeyPolicy.MIN_RSA_BITS
    ) -> tuple[Any, int, KeyType]:
        try:
            tags = cls.parse(txt)
        except ValueError as exc:
            raise KeyRecordError(KeyRecordError.HAS_SYNTAX_ERROR) from exc
        raw, key_type = cls.get_encoded_public_key(tags)
        match key_type:
            case KeyType.MLDSA44:
                return cls.load_mldsa_public_key(raw)
            case _:
                return cls.load_rsa_public_key(raw, min_bits)


class KeyRecordSet:
    def __init__(self, records: list[bytes]) -> None:
        self.records = records

    def filter(self) -> list[bytes]:
        return [
            record
            for record in self.records
            if KeyRecord.get_version(record.decode("latin-1")) in (None, "DKIM1")
        ]

    def get_single(self) -> bytes:
        filtered = self.filter()
        match len(filtered):
            case 0:
                raise KeyRecordNotFoundError()
            case 1:
                return filtered[0]
            case _:
                raise KeyRecordError(KeyRecordError.HAS_MULTIPLE_RECORDS)


class DnsJsonKeySource:
    @classmethod
    def get_records(
        cls, dns_data: Mapping[str, object], domain: str, label: str
    ) -> list[bytes]:
        domain_entries = dns_data.get(domain)
        if not domain_entries:
            return []
        if not isinstance(domain_entries, Mapping):
            raise DnsTypeError(DnsTypeError.JSON_DOMAIN)
        entries = domain_entries.get(label)
        if not entries:
            return []
        if not isinstance(entries, (list, tuple)):
            raise DnsTypeError(DnsTypeError.JSON_LABEL)
        return cls.convert_entries(entries)

    @classmethod
    def convert_entries(cls, entries: Iterable[object]) -> list[bytes]:
        records: list[bytes] = []
        for entry in entries:
            if not isinstance(entry, (list, tuple)) or len(entry) != 2:
                raise DnsTypeError(DnsTypeError.JSON_RECORD)
            entry_type, value = entry
            if str(entry_type).lower() != "txt":
                continue
            records.append(cls.convert_value(value))
        return records

    @staticmethod
    def convert_value(value: object) -> bytes:
        if isinstance(value, str):
            return value.encode("latin-1")
        if isinstance(value, bytes):
            return value
        if isinstance(value, (list, tuple)):
            return b"".join(
                part if isinstance(part, bytes) else str(part).encode("latin-1")
                for part in value
            )
        raise DnsTypeError(DnsTypeError.JSON_TXT)


class KeyLoader:
    @classmethod
    def validate_rsa_private_key(
        cls, key: rsa.RSAPrivateKey
    ) -> tuple[Any, SignatureAlgorithm]:
        if key.key_size < KeyPolicy.MIN_RSA_BITS:
            raise KeyFormatError.rsa_key_too_short(KeyPolicy.MIN_RSA_BITS)
        if key.public_key().public_numbers().e != KeyPolicy.REQUIRED_RSA_EXPONENT:
            raise KeyFormatError(KeyFormatError.RSA_EXPONENT)
        return key, SignatureAlgorithm.RSA_SHA256

    @classmethod
    def load_raw_key(cls, raw: bytes) -> object | None:
        try:
            if b"-----BEGIN" in raw:
                return serialization.load_pem_private_key(raw, password=None)
            return serialization.load_der_private_key(raw, password=None)
        except ValueError, TypeError, UnsupportedAlgorithm:
            return None

    @staticmethod
    def extract_seed(raw: bytes) -> bytes | None:
        if len(raw) == 32:
            return raw
        try:
            return base64.b64decode(
                TagList.strip_fws(raw.decode("ascii")), validate=True
            )
        except ValueError, UnicodeDecodeError, binascii.Error:
            return None

    @classmethod
    def load_from_seed(
        cls, seed: bytes, algorithm_hint: str | None
    ) -> tuple[Any, SignatureAlgorithm]:
        match algorithm_hint:
            case SignatureAlgorithm.RSA_SHA256:
                raise KeyFormatError(KeyFormatError.RSA_PEM_OR_DER)
            case SignatureAlgorithm.MLDSA44:
                if mldsa is None:
                    raise KeyFormatError(KeyFormatError.MLDSA_UNAVAILABLE)
                return (
                    mldsa.MLDSA44PrivateKey.from_seed_bytes(seed),
                    SignatureAlgorithm.MLDSA44,
                )
            case _:
                raise KeyFormatError(KeyFormatError.COULD_NOT_LOAD)

    @classmethod
    def load(
        cls, data: object, algorithm_hint: str | None = None
    ) -> tuple[Any, SignatureAlgorithm]:
        if algorithm_hint is not None and algorithm_hint not in (
            KeyPolicy.SIGNATURE_ALGORITHMS
        ):
            raise ParameterError.unsupported_signature_algorithm(algorithm_hint)
        raw: bytes | None = None
        if isinstance(data, (bytes, bytearray, str)):
            raw = data.encode("utf-8") if isinstance(data, str) else bytes(data)
            loaded = cls.load_raw_key(raw)
        else:
            loaded = data
        if isinstance(loaded, rsa.RSAPrivateKey):
            return cls.validate_rsa_private_key(loaded)
        if mldsa is not None and isinstance(loaded, mldsa.MLDSA44PrivateKey):
            return loaded, SignatureAlgorithm.MLDSA44
        if loaded is not None:
            raise KeyFormatError(KeyFormatError.COULD_NOT_LOAD)
        seed = cls.extract_seed(raw) if raw is not None else None
        if seed is None or len(seed) != 32:
            raise KeyFormatError(KeyFormatError.COULD_NOT_LOAD)
        return cls.load_from_seed(seed, algorithm_hint)


class SignatureCipher:
    @classmethod
    def get_rsa_sha256_parameters(cls, data: bytes) -> tuple[bytes, Any, Any]:
        return (
            hashlib.sha256(data).digest(),
            padding.PKCS1v15(),
            utils.Prehashed(hashes.SHA256()),
        )

    @classmethod
    def sign(cls, private_key: Any, algorithm: str, data: bytes) -> bytes:
        match algorithm:
            case SignatureAlgorithm.RSA_SHA256:
                return private_key.sign(*cls.get_rsa_sha256_parameters(data))
            case SignatureAlgorithm.MLDSA44:
                return private_key.sign(data, context=KeyPolicy.MLDSA_CONTEXT)
            case _:
                raise ParameterError.unsupported_signature_algorithm(algorithm)

    @classmethod
    def verify(
        cls,
        public_key: Any,
        algorithm: str,
        data: bytes,
        signature: bytes,
    ) -> bool:
        try:
            match algorithm:
                case SignatureAlgorithm.RSA_SHA256:
                    public_key.verify(signature, *cls.get_rsa_sha256_parameters(data))
                    return True
                case SignatureAlgorithm.MLDSA44:
                    public_key.verify(signature, data, context=KeyPolicy.MLDSA_CONTEXT)
                    return True
                case _:
                    return False
        except InvalidSignature, ValueError, TypeError:
            return False


def classify_hash_algorithm(algorithm: str) -> AlgorithmStatus:
    return KeyPolicy.classify_hash(algorithm)


def classify_signature_algorithm(algorithm: str) -> AlgorithmStatus:
    return KeyPolicy.classify_signature(algorithm)


def parse_key_record(txt: str) -> dict[str, str]:
    return KeyRecord.parse(txt)


def parse_public_key_record(
    txt: str, *, min_bits: int = KeyPolicy.MIN_RSA_BITS
) -> tuple[Any, int, KeyType]:
    return KeyRecord.parse_public(txt, min_bits=min_bits)


def evaluate_pk(
    name: object,
    record: bytes | str | None,
    *,
    min_bits: int = KeyPolicy.MIN_RSA_BITS,
) -> tuple[Any, int, bytes, bool]:
    if not record:
        raise KeyFormatError.missing_public_key(name)
    if isinstance(record, bytes):
        try:
            text = record.decode("ascii")
        except UnicodeDecodeError as exc:
            raise KeyFormatError(KeyFormatError.PUBLIC_KEY_NOT_ASCII) from exc
    else:
        text = record
    try:
        key, key_size, key_type = parse_public_key_record(text, min_bits=min_bits)
    except KeyRecordError as exc:
        raise KeyFormatError(str(exc)) from exc
    return key, key_size, key_type.encode("ascii"), False


def fetch_public_key(
    domain: str,
    selector: str,
    dnsfunc: object,
    timeout: float = 5,
    *,
    min_bits: int = KeyPolicy.MIN_RSA_BITS,
) -> tuple[Any, int, KeyType]:
    name = f"{selector}._domainkey.{domain}".rstrip(".") + "."
    records = lookup_txt_records(dnsfunc, name.encode("ascii"), timeout)
    record = KeyRecordSet(records).get_single()
    return parse_public_key_record(record.decode("latin-1"), min_bits=min_bits)


def lookup_public_key(
    domain: str,
    selector: str,
    dns_source: object,
    timeout: float = 5,
    *,
    min_bits: int = KeyPolicy.MIN_RSA_BITS,
) -> tuple[Any, KeyType]:
    domain_name = domain.rstrip(".")
    selector_name = selector.rstrip(".")
    if callable(dns_source):
        key, _key_size, key_type = fetch_public_key(
            domain_name, selector_name, dns_source, timeout, min_bits=min_bits
        )
        return key, key_type
    if hasattr(dns_source, "txt_records"):
        query = f"{selector_name}._domainkey.{domain_name}."
        records = [
            TxtRecord.to_bytes(record) for record in dns_source.txt_records(query)
        ]
    elif isinstance(dns_source, dict):
        records = DnsJsonKeySource.get_records(
            dns_source, domain_name, f"{selector_name}._domainkey"
        )
    else:
        raise DnsTypeError(DnsTypeError.UNSUPPORTED_SOURCE)
    record = KeyRecordSet(records).get_single()
    key, _key_size, key_type = parse_public_key_record(
        record.decode("latin-1"), min_bits=min_bits
    )
    return key, key_type


def load_pk_from_dns(
    name: bytes | str,
    dnsfunc: object = None,
    timeout: float = 5,
    *,
    min_bits: int = KeyPolicy.MIN_RSA_BITS,
) -> tuple[Any, int, bytes, bool]:
    resolver = fetch_txt_records if dnsfunc is None else dnsfunc
    name_bytes = name.encode("ascii") if isinstance(name, str) else name
    records = lookup_txt_records(resolver, name_bytes, timeout)
    try:
        record = KeyRecordSet(records).get_single()
    except KeyError as exc:
        raise KeyFormatError(KeyFormatError.MISSING_PUBLIC_KEY) from exc
    except KeyRecordError as exc:
        raise KeyFormatError(exc.what) from exc
    return evaluate_pk(name, record, min_bits=min_bits)


def load_private_key(
    data: object, algorithm_hint: str | None = None
) -> tuple[Any, SignatureAlgorithm]:
    return KeyLoader.load(data, algorithm_hint)


def sign_data(private_key: Any, algorithm: str, data: bytes) -> bytes:
    return SignatureCipher.sign(private_key, algorithm, data)


def verify_data(public_key: Any, algorithm: str, data: bytes, signature: bytes) -> bool:
    return SignatureCipher.verify(public_key, algorithm, data, signature)


__all__ = [
    "AlgorithmStatus",
    "HashAlgorithm",
    "KeyFormatError",
    "KeyLoader",
    "KeyPolicy",
    "KeyRecord",
    "KeyRecordError",
    "KeyRecordSet",
    "KeyType",
    "SignatureAlgorithm",
    "classify_hash_algorithm",
    "classify_signature_algorithm",
    "evaluate_pk",
    "fetch_public_key",
    "load_pk_from_dns",
    "load_private_key",
    "lookup_public_key",
    "parse_key_record",
    "parse_public_key_record",
    "sign_data",
    "verify_data",
]
