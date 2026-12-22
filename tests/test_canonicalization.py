import hashlib

import pytest

from dkim2 import (
    MessageCanonicalizer,
    blank_signature_values,
    calculate_body_hash,
    calculate_header_hash,
    canonicalize_header_field,
    canonicalize_signature_header,
    get_header_name,
    has_malformed_header,
    is_header_hashed,
    parse_message,
)


def test_parse_message_headers_and_body() -> None:
    raw = b"From: a@example.com\r\nSubject: hi\r\n\r\nbody\r\n"
    headers, body = parse_message(raw)
    assert headers == [b"From: a@example.com", b"Subject: hi"]
    assert body == b"body\r\n"


def test_parse_message_keeps_folded_headers() -> None:
    raw = b"Subject: first\r\n second\r\nFrom: a@example.com\r\n\r\nbody"
    headers, body = parse_message(raw)
    assert headers == [b"Subject: first\r\n second", b"From: a@example.com"]
    assert body == b"body"


def test_parse_message_leading_blank_line() -> None:
    assert parse_message(b"\r\nbody") == ([], b"body")
    assert parse_message(b"\nbody") == ([], b"body")


def test_parse_message_without_body_separator() -> None:
    assert parse_message(b"From: a@example.com") == ([b"From: a@example.com"], b"")


def test_malformed_header_detection() -> None:
    assert not has_malformed_header([b"From: a@example.com"])
    assert has_malformed_header([b" From: a@example.com"])


def test_header_name_and_ignored_headers() -> None:
    assert get_header_name(b"From: a@example.com") == b"from"
    assert is_header_hashed(b"from")
    assert not is_header_hashed(b"dkim2-signature")
    assert not is_header_hashed(b"x-custom")


def test_canonicalize_header_field() -> None:
    assert (
        canonicalize_header_field(b"Subject:  Hello\r\n   World ")
        == b"subject:Hello World"
    )


def test_canonicalize_signature_header_unfolds_and_removes_whitespace() -> None:
    raw = b"DKIM2-Signature: i=1;\r\n s=s1:rsa-sha256:abc ;"
    assert (
        canonicalize_signature_header(raw)
        == b"dkim2-signature:i=1;s=s1:rsa-sha256:abc;\r\n"
    )


def test_blank_signature_values() -> None:
    raw = b"DKIM2-Signature: i=1; s=s1:rsa-sha256:AAAA:BBBB,|s2:mldsa44:CCCC:DDDD;"
    assert blank_signature_values(raw) == (
        b"DKIM2-Signature: i=1; s=s1:rsa-sha256:,|s2:mldsa44:;"
    )


def test_header_hash_ignores_ignored_headers() -> None:
    headers = [b"From: a@example.com", b"Received: by mx", b"Subject: hi"]
    only_relevant = [b"From: a@example.com", b"Subject: hi"]
    assert calculate_header_hash(headers) == calculate_header_hash(only_relevant)


def test_body_hash_trims_trailing_empty_lines() -> None:
    assert (
        calculate_body_hash(b"hello\r\n\r\n") == hashlib.sha512(b"hello\r\n").digest()
    )
    assert calculate_body_hash(b"") == hashlib.sha512(b"\r\n").digest()


def test_unsupported_hash_algorithm_raises() -> None:
    with pytest.raises(ValueError, match="unsupported hash algorithm"):
        MessageCanonicalizer.calculate_hash(b"data", "sha1")
