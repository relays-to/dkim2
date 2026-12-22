import base64
import hashlib

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from dkim2 import (
    AlgorithmStatus,
    DnsJsonKeySource,
    KeyFormatError,
    KeyLoader,
    KeyRecord,
    KeyRecordError,
    KeyRecordSet,
    KeyType,
    ParameterError,
    SignatureAlgorithm,
    classify_hash_algorithm,
    classify_signature_algorithm,
    evaluate_pk,
    fetch_public_key,
    load_pk_from_dns,
    lookup_public_key,
    parse_key_record,
    parse_public_key_record,
)
from dkim2.keys import SignatureCipher, sign_data, verify_data


def test_key_record_parse() -> None:
    assert parse_key_record("v=DKIM1; k=rsa; p=abc") == {
        "v": "DKIM1",
        "k": "rsa",
        "p": "abc",
    }
    assert KeyRecord.get_version("v=DKIM1; p=abc") == "DKIM1"
    assert KeyRecord.get_version("p=abc") is None
    with pytest.raises(ValueError, match="invalid key record version"):
        parse_key_record("v=DKIM2; p=abc")
    with pytest.raises(ValueError, match="invalid key record"):
        parse_key_record("broken")


def test_algorithm_classification() -> None:
    assert classify_hash_algorithm("sha512") == AlgorithmStatus.OK
    assert classify_hash_algorithm("sha1") == AlgorithmStatus.INSECURE
    assert classify_hash_algorithm("sha3") == AlgorithmStatus.UNKNOWN
    assert classify_signature_algorithm("rsa-sha256") == AlgorithmStatus.OK
    assert classify_signature_algorithm("rsa-sha1") == AlgorithmStatus.INSECURE
    assert classify_signature_algorithm("ed25519") == AlgorithmStatus.UNKNOWN


def test_parse_public_key_record(rsa_material) -> None:
    key, bits, key_type = parse_public_key_record(rsa_material.public_record)
    assert key.key_size == bits == 3072
    assert key_type == KeyType.RSA


def test_parse_public_key_record_errors(rsa_material) -> None:
    with pytest.raises(KeyRecordError, match="has a syntax error"):
        parse_public_key_record("v=DKIM1")
    with pytest.raises(KeyRecordError, match="has been revoked"):
        parse_public_key_record("v=DKIM1; p=")
    with pytest.raises(KeyRecordError, match="algorithm mismatch"):
        parse_public_key_record("v=DKIM1; k=ed25519; p=abc")

    small_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_der = small_key.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    record = "v=DKIM1; p=" + base64.b64encode(public_der).decode("ascii")
    with pytest.raises(KeyRecordError, match="too short"):
        parse_public_key_record(record)


def test_parse_public_key_record_mldsa() -> None:
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa
    except ImportError:
        pytest.skip("ML-DSA is not available")
    key = mldsa.MLDSA44PrivateKey.from_seed_bytes(bytes(32))
    public_raw = key.public_key().public_bytes_raw()
    record = "v=DKIM1; k=mldsa44; p=" + base64.b64encode(public_raw).decode("ascii")
    parsed, bits, key_type = parse_public_key_record(record)
    assert bits == 1312 * 8
    assert key_type == KeyType.MLDSA44
    assert parsed.public_bytes_raw() == public_raw


def test_key_record_set() -> None:
    records = [b"v=DKIM1; p=abc", b"v=DKIM2; p=def"]
    key_set = KeyRecordSet(records)
    assert key_set.filter() == [b"v=DKIM1; p=abc"]
    assert key_set.get_single() == b"v=DKIM1; p=abc"
    with pytest.raises(KeyError):
        KeyRecordSet([b"v=DKIM2; p=abc"]).get_single()
    with pytest.raises(KeyRecordError, match="multiple records"):
        KeyRecordSet([b"p=one", b"p=two"]).get_single()


def test_dns_json_key_source() -> None:
    dns_data = {
        "example.com": {
            "s1._domainkey": [
                ["TXT", "v=DKIM1; p=abc"],
                ["TXT", ["part1", "part2"]],
                ["A", "1.2.3.4"],
            ]
        }
    }
    assert DnsJsonKeySource.get_records(dns_data, "example.com", "s1._domainkey") == [
        b"v=DKIM1; p=abc",
        b"part1part2",
    ]
    assert DnsJsonKeySource.get_records({}, "example.com", "s1._domainkey") == []
    with pytest.raises(TypeError, match="domain entry"):
        DnsJsonKeySource.get_records({"example.com": 1}, "example.com", "label")
    with pytest.raises(TypeError, match="label entry"):
        DnsJsonKeySource.get_records(
            {"example.com": {"label": "bad"}}, "example.com", "label"
        )
    with pytest.raises(TypeError, match="pair"):
        DnsJsonKeySource.get_records(
            {"example.com": {"label": [["TXT"]]}}, "example.com", "label"
        )
    with pytest.raises(TypeError, match="TXT value"):
        DnsJsonKeySource.get_records(
            {"example.com": {"label": [["TXT", 1]]}}, "example.com", "label"
        )


def test_key_loader_loads_rsa_keys(rsa_material) -> None:
    key, algorithm = KeyLoader.load(rsa_material.private_pem)
    assert key.key_size == 3072
    assert algorithm == SignatureAlgorithm.RSA_SHA256
    der_key, der_algorithm = KeyLoader.load(rsa_material.private_der)
    assert der_key.key_size == 3072
    assert der_algorithm == SignatureAlgorithm.RSA_SHA256
    with pytest.raises(ParameterError, match="unsupported signature algorithm"):
        KeyLoader.load(rsa_material.private_pem, "rsa-sha1")


def test_key_loader_rejects_invalid_keys() -> None:
    with pytest.raises(KeyFormatError, match="could not load private key"):
        KeyLoader.load(b"not a key")
    small_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    with pytest.raises(KeyFormatError, match="at least 3072 bits"):
        KeyLoader.load(small_key)


def test_key_loader_loads_mldsa_seed() -> None:
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa
    except ImportError:
        pytest.skip("ML-DSA is not available")
    seed = bytes(range(32))
    key, algorithm = KeyLoader.load(seed, "mldsa44")
    assert isinstance(key, mldsa.MLDSA44PrivateKey)
    assert algorithm == SignatureAlgorithm.MLDSA44
    encoded = base64.b64encode(seed)
    b64_key, b64_algorithm = KeyLoader.load(encoded, "mldsa44")
    assert isinstance(b64_key, mldsa.MLDSA44PrivateKey)
    assert b64_algorithm == SignatureAlgorithm.MLDSA44
    with pytest.raises(KeyFormatError, match="PEM or DER"):
        KeyLoader.load(seed, "rsa-sha256")
    with pytest.raises(KeyFormatError, match="could not load private key"):
        KeyLoader.load(seed)


def test_signature_cipher(rsa_material) -> None:
    data = b"payload"
    signature = sign_data(rsa_material.private_key, SignatureAlgorithm.RSA_SHA256, data)
    public_key = rsa_material.private_key.public_key()
    assert verify_data(public_key, SignatureAlgorithm.RSA_SHA256, data, signature)
    assert not verify_data(public_key, SignatureAlgorithm.RSA_SHA256, data, b"bad")


def test_signature_cipher_rsa_prehash() -> None:
    from cryptography.hazmat.primitives.asymmetric import utils

    data = b"payload"
    digest, padding_obj, prehashed = SignatureCipher.get_rsa_sha256_parameters(data)
    assert digest == hashlib.sha256(data).digest()
    assert padding_obj is not None
    assert isinstance(prehashed, utils.Prehashed)


def test_evaluate_pk(rsa_material) -> None:
    key, bits, key_type, is_strict = evaluate_pk(
        "example.com", rsa_material.public_record.encode("ascii")
    )
    assert key.key_size == bits == 3072
    assert key_type == b"rsa"
    assert not is_strict
    with pytest.raises(KeyFormatError, match="missing public key"):
        evaluate_pk("example.com", None)
    with pytest.raises(KeyFormatError, match="not ASCII"):
        evaluate_pk("example.com", b"\xff")
    with pytest.raises(KeyFormatError, match="has been revoked"):
        evaluate_pk("example.com", "v=DKIM1; p=")


def test_fetch_and_lookup_public_key(rsa_material) -> None:
    record = rsa_material.public_record
    key, bits, key_type = fetch_public_key(
        "example.com", "s1", lambda name, timeout: [record.encode("ascii")]
    )
    assert key.key_size == bits == 3072
    assert key_type == KeyType.RSA

    key_again, key_type_again = lookup_public_key(
        "example.com", "s1", lambda name, timeout: [record.encode("ascii")]
    )
    assert key_again.key_size == 3072
    assert key_type_again == KeyType.RSA

    key_dict, _ = lookup_public_key(
        "example.com",
        "s1",
        {"example.com": {"s1._domainkey": [["TXT", record]]}},
    )
    assert key_dict.key_size == 3072

    class Source:
        def txt_records(self, query: str) -> list[str]:
            assert query == "s1._domainkey.example.com."
            return [record]

    key_source, _ = lookup_public_key("example.com", "s1", Source())
    assert key_source.key_size == 3072
    with pytest.raises(TypeError, match="unsupported DNS source"):
        lookup_public_key("example.com", "s1", object())


def test_load_pk_from_dns(rsa_material) -> None:
    key, bits, _key_type, _strict = load_pk_from_dns(
        b"s1._domainkey.example.com.",
        lambda name, timeout: [rsa_material.public_record.encode("ascii")],
    )
    assert key.key_size == bits == 3072
    with pytest.raises(KeyFormatError, match="missing public key"):
        load_pk_from_dns(b"s1._domainkey.example.com.", lambda name, timeout: [])
