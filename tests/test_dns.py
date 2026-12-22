import pytest

from dkim2 import (
    DnsTimeoutError,
    TxtRecord,
    get_txt,
    get_txt_records,
    lookup_txt_records,
)


def test_txt_record_to_bytes() -> None:
    assert TxtRecord.to_bytes(b"abc") == b"abc"
    assert TxtRecord.to_bytes("abc") == b"abc"
    assert TxtRecord.to_bytes([b"a", "b", [b"c"]]) == b"abc"
    with pytest.raises(TypeError, match="DNS record"):
        TxtRecord.to_bytes(1)


def test_lookup_txt_records_callback_shapes() -> None:
    def returns_none(name, timeout):
        del name, timeout

    def returns_bytes(name, timeout):
        del name, timeout
        return b"abc"

    def returns_list(name, timeout):
        del name, timeout
        return ["a", b"b"]

    def returns_invalid(name, timeout):
        del name, timeout
        return 1

    assert lookup_txt_records(returns_none, b"name", 5) == []
    assert lookup_txt_records(returns_bytes, b"name", 5) == [b"abc"]
    assert lookup_txt_records(returns_list, b"name", 5) == [b"a", b"b"]
    with pytest.raises(TypeError, match="DNS callback"):
        lookup_txt_records(returns_invalid, b"name", 5)


def test_get_txt_records_uses_dns_resolver(monkeypatch: pytest.MonkeyPatch) -> None:
    import dns.resolver

    class Rdata:
        strings = (b"part1", b"part2")

    class Answer:
        rrset = object()

        def __iter__(self):
            return iter([Rdata()])

    monkeypatch.setattr(dns.resolver, "resolve", lambda *args, **kwargs: Answer())
    assert get_txt_records("example.com") == [b"part1part2"]
    assert get_txt("example.com") == b"part1part2"


def test_get_txt_records_nxdomain_and_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import dns.resolver

    def raise_nxdomain(*args, **kwargs):
        del args, kwargs
        raise dns.resolver.NXDOMAIN

    monkeypatch.setattr(dns.resolver, "resolve", raise_nxdomain)
    assert get_txt_records("example.com") == []

    def raise_timeout(*args, **kwargs):
        del args, kwargs
        raise dns.resolver.LifetimeTimeout

    monkeypatch.setattr(dns.resolver, "resolve", raise_timeout)
    with pytest.raises(DnsTimeoutError, match="DNS lookup failed"):
        get_txt_records("example.com")
