import base64

import pytest

from dkim2 import (
    DKIM2,
    ParameterError,
    VerificationStatus,
    Verifier,
    dkim_verify,
    parse_message,
    sign,
    verify,
    verify_result,
)

from .conftest import make_dnsfunc

MESSAGE = (
    b"From: alice@example.com\r\n"
    b"To: bob@example.org\r\n"
    b"Subject: test\r\n"
    b"\r\n"
    b"Hello world\r\n"
)


def sign_message(message: bytes, rsa_material, **kwargs) -> bytes:
    defaults = {
        "mail_from": b"alice@example.com",
        "recipients": [b"bob@example.org"],
        "timestamp": 1700000000,
    }
    defaults.update(kwargs)
    signature = sign(
        message,
        b"s1",
        b"example.com",
        rsa_material.private_pem,
        **defaults,
    )
    headers, _body = parse_message(signature + message)
    del headers
    return signature + message


def test_sign_and_verify_round_trip(rsa_material) -> None:
    signed = sign_message(MESSAGE, rsa_material)
    result = verify_result(
        signed,
        dnsfunc=make_dnsfunc(rsa_material.public_record),
        mail_from=b"alice@example.com",
        recipients=[b"bob@example.org"],
        now=1700000100,
    )
    assert result.ok
    assert result.status == VerificationStatus.PASS
    assert result.domain == "example.com"
    assert result.failing_sequence is None
    assert verify(
        signed,
        dnsfunc=make_dnsfunc(rsa_material.public_record),
        mail_from=b"alice@example.com",
        recipients=[b"bob@example.org"],
        now=1700000100,
    )
    assert dkim_verify(
        signed,
        dnsfunc=make_dnsfunc(rsa_material.public_record),
        mail_from=b"alice@example.com",
        recipients=[b"bob@example.org"],
        now=1700000100,
    )


def test_verify_none_when_unsigned() -> None:
    result = verify_result(MESSAGE, now=1700000100)
    assert not result.ok
    assert result.status == VerificationStatus.NONE
    assert result.errors == []
    assert not verify(MESSAGE)


def test_verify_fails_on_tampered_body(rsa_material) -> None:
    signed = sign_message(MESSAGE, rsa_material)
    tampered = signed.replace(b"Hello world", b"Hello there")
    result = verify_result(
        tampered,
        dnsfunc=make_dnsfunc(rsa_material.public_record),
        mail_from=b"alice@example.com",
        recipients=[b"bob@example.org"],
        now=1700000100,
    )
    assert not result.ok
    assert result.status == VerificationStatus.FAIL
    assert "mismatch" in result.message


def test_verify_envelope_and_timestamp_errors(rsa_material) -> None:
    signed = sign_message(MESSAGE, rsa_material)
    dnsfunc = make_dnsfunc(rsa_material.public_record)
    wrong_sender = verify_result(
        signed,
        dnsfunc=dnsfunc,
        mail_from=b"mallory@example.net",
        recipients=[b"bob@example.org"],
        now=1700000100,
    )
    assert wrong_sender.status == VerificationStatus.FAIL
    assert "MAIL FROM" in wrong_sender.message
    expired = verify_result(signed, dnsfunc=dnsfunc, now=1800000000)
    assert expired.status == VerificationStatus.FAIL
    assert "signature expired" in expired.message
    future = verify_result(signed, dnsfunc=dnsfunc, now=1600000000)
    assert future.status == VerificationStatus.FAIL
    assert "signature is from the future" in future.message


def test_verify_perm_errors(rsa_material) -> None:
    signed = sign_message(MESSAGE, rsa_material)
    dnsfunc = make_dnsfunc(rsa_material.public_record)
    headers, body = parse_message(signed)
    duplicate = b"\r\n".join([*headers, headers[1]]) + b"\r\n\r\n" + body
    result = verify_result(duplicate, dnsfunc=dnsfunc, now=1700000100)
    assert result.status == VerificationStatus.PERMERROR
    assert "duplicated" in result.message
    malformed = b"Bad Header\r\n" + signed
    result = verify_result(malformed, dnsfunc=dnsfunc, now=1700000100)
    assert result.status == VerificationStatus.PERMERROR
    assert "malformed" in result.message
    result = verify_result(
        b"DKIM2-Signature: broken\r\nMessage-Instance: broken\r\n\r\nbody\r\n",
        dnsfunc=dnsfunc,
        now=1700000100,
    )
    assert result.status == VerificationStatus.PERMERROR


def test_verify_temperror_on_dns_timeout(rsa_material) -> None:
    from dkim2 import DnsTimeoutError

    signed = sign_message(MESSAGE, rsa_material)

    def timeout(name, timeout=5):
        del name, timeout
        raise DnsTimeoutError("boom")

    result = verify_result(signed, dnsfunc=timeout, now=1700000100)
    assert result.status == VerificationStatus.TEMPERROR


def test_class_api_sign_and_verify(rsa_material) -> None:
    with pytest.raises(Exception, match="no message set"):
        DKIM2().sign(b"s1", b"example.com", rsa_material.private_pem)
    signer = DKIM2(MESSAGE)
    signature = signer.sign(
        b"s1",
        b"example.com",
        rsa_material.private_pem,
        mail_from=b"alice@example.com",
        recipients=[b"bob@example.org"],
        timestamp=1700000000,
    )
    signer.set_message(signature + MESSAGE)
    assert signer.present()
    assert signer.verify(
        dnsfunc=make_dnsfunc(rsa_material.public_record), now=1700000100
    )
    assert signer.domain == b"example.com"
    assert signer.selector == b"s1"
    signer.tlsrpt = True
    with pytest.raises(ParameterError, match="tlsrpt"):
        signer.verify_result(dnsfunc=make_dnsfunc(rsa_material.public_record))


def test_sign_rejects_unsupported_arguments(rsa_material) -> None:
    common = {
        "mail_from": b"alice@example.com",
        "recipients": [b"bob@example.org"],
    }
    cases = [
        {"identity": b"x"},
        {"canonicalize": (b"simple", b"simple")},
        {"include_headers": [b"from"]},
        {"length": True},
        {"tlsrpt": True},
    ]
    for kwargs in cases:
        with pytest.raises(ParameterError):
            sign(
                MESSAGE,
                b"s1",
                b"example.com",
                rsa_material.private_pem,
                **common,
                **kwargs,
            )
    with pytest.raises(ParameterError, match="timestamp"):
        sign(
            MESSAGE,
            b"s1",
            b"example.com",
            rsa_material.private_pem,
            timestamp=-1,
            **common,
        )
    with pytest.raises(ParameterError, match="nonce"):
        sign(
            MESSAGE,
            b"s1",
            b"example.com",
            rsa_material.private_pem,
            nonce="a b",
            **common,
        )


def test_sign_and_verify_multiple_recipients_and_handoff(rsa_material) -> None:
    signature = sign(
        MESSAGE,
        b"s1",
        b"example.com",
        rsa_material.private_pem,
        mail_from=b"alice@example.com",
        recipients=[b"bob@example.org", b"carol@example.org"],
        timestamp=1700000000,
    )
    assert b"f=exploded" not in signature
    signed = signature + MESSAGE
    result = verify_result(
        signed,
        dnsfunc=make_dnsfunc(rsa_material.public_record),
        mail_from=b"alice@example.com",
        recipients=[b"bob@example.org", b"carol@example.org"],
        now=1700000100,
    )
    assert result.ok

    handoff_signature = sign(
        MESSAGE,
        b"s1",
        b"example.com",
        rsa_material.private_pem,
        next_domain=b"example.org",
        timestamp=1700000000,
    )
    assert b"nd=example.org" in handoff_signature
    handoff = verify_result(
        handoff_signature + MESSAGE,
        dnsfunc=make_dnsfunc(rsa_material.public_record),
        now=1700000100,
    )
    assert handoff.status == VerificationStatus.FAIL
    assert "unexpected nd=" in handoff.message
    assert verify_result(
        handoff_signature + MESSAGE,
        dnsfunc=make_dnsfunc(rsa_material.public_record),
        now=1700000100,
        accept_next_domain="example.org",
    ).ok


def test_chain_signing_and_recipe(rsa_material) -> None:
    dnsfunc = make_dnsfunc(rsa_material.public_record)
    first_signature = sign(
        MESSAGE,
        b"s1",
        b"example.com",
        rsa_material.private_pem,
        mail_from=b"alice@example.com",
        recipients=[b"bob@example.org"],
        timestamp=1700000000,
    )
    first_signed = first_signature + MESSAGE
    changed = first_signed.replace(b"Subject: test", b"Subject: changed").replace(
        b"Hello world", b"Hello changed"
    )
    second_signature = sign(
        changed,
        b"s1",
        b"example.org",
        rsa_material.private_pem,
        mail_from=b"bob@example.org",
        recipients=[b"carol@example.net"],
        timestamp=1700000010,
        previous_message=first_signed,
        dnsfunc=dnsfunc,
        skip_timestamp_check=True,
    )
    second_signed = second_signature + changed
    assert b"i=2" in second_signature
    assert b"Message-Instance: m=2" in second_signature
    assert b"r=" in second_signature
    result = verify_result(
        second_signed,
        dnsfunc=dnsfunc,
        mail_from=b"bob@example.org",
        recipients=[b"carol@example.net"],
        now=1700000100,
    )
    assert result.ok
    assert result.domain == "example.org"


def test_mldsa_sign_and_verify(rsa_material) -> None:
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa
    except ImportError:
        pytest.skip("ML-DSA is not available")
    key = mldsa.MLDSA44PrivateKey.generate()
    public_raw = key.public_key().public_bytes_raw()
    record = "v=DKIM1; k=mldsa44; p=" + base64.b64encode(public_raw).decode("ascii")
    signature = sign(
        MESSAGE,
        b"s1",
        b"example.com",
        key,
        signature_algorithm="mldsa44",
        mail_from=b"alice@example.com",
        recipients=[b"bob@example.org"],
        timestamp=1700000000,
    )
    assert b"mldsa44" in signature
    result = verify_result(
        signature + MESSAGE,
        dnsfunc=make_dnsfunc(record),
        mail_from=b"alice@example.com",
        recipients=[b"bob@example.org"],
        now=1700000100,
    )
    assert result.ok


def test_policy_states() -> None:
    from dkim2 import PolicyState
    from dkim2.verification import PolicyCache

    def dnsfunc(name, timeout=5):
        del name, timeout
        return []

    cache = PolicyCache(dnsfunc, 5, lambda domain: [])
    assert cache.get_state("example.com") == PolicyState.OPEN
    cache = PolicyCache(dnsfunc, 5, lambda domain: ["v=DKIM1; p=abc; f=strict"])
    assert cache.get_state("example.com") == PolicyState.STRICT
    cache = PolicyCache(dnsfunc, 5, lambda domain: ["v=DKIM1; p=abc", "v=DKIM1; p=def"])
    assert cache.get_state("example.com") == PolicyState.MULTIPLE
    cache = PolicyCache(dnsfunc, 5, lambda domain: ["v=DKIM1; p=abc; f=unknown:strict"])
    assert cache.get_state("example.com") == PolicyState.STRICT


def test_parse_helpers() -> None:
    instance = Verifier.parse_message_instance(
        b"Message-Instance: m=1; h=sha512:aGVsbG8=:aGVsbG8=;"
    )
    assert instance.version == 1
    field = Verifier.parse_signature_field(
        b"DKIM2-Signature: i=1; m=1; t=1700000000; d=example.com; "
        b"mf=PD4=; rt=PGJvYkBleGFtcGxlLm9yZz4=; "
        b"s=s1:rsa-sha256:aGVsbG8=;"
    )
    assert field.sequence == 1
    assert field.mail_from_path == "<>"
    with pytest.raises(ValueError, match="missing number"):
        Verifier.parse_positive_integer(None)
    with pytest.raises(ValueError, match="invalid number"):
        Verifier.parse_positive_integer("abc")
    assert Verifier.get_smallest_duplicate([3, 1, 2, 1, 3]) == 1
    assert Verifier.get_smallest_duplicate([1, 2, 3]) is None
