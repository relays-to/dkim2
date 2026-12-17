from collections.abc import Callable

from .exceptions import DnsTimeoutError


class TxtRecord:
    @classmethod
    def to_bytes(cls, item: object) -> bytes:
        if isinstance(item, bytes):
            return item
        if isinstance(item, str):
            return item.encode("utf-8")
        if isinstance(item, (list, tuple)):
            return b"".join(cls.to_bytes(part) for part in item)
        raise TypeError("DNS record must be bytes, str, or a sequence of them")


def get_txt_records(name: bytes | str, timeout: float = 5) -> list[bytes]:
    try:
        import dns.exception
        import dns.resolver
    except ImportError as exc:
        raise RuntimeError("dnspython is required for DNS lookups") from exc
    name_text = name.decode("ascii") if isinstance(name, bytes) else str(name)
    try:
        answer = dns.resolver.resolve(
            name_text,
            "TXT",
            lifetime=timeout,
            search=True,
            raise_on_no_answer=False,
        )
    except dns.resolver.NXDOMAIN, dns.resolver.NoAnswer:
        return []
    except (
        dns.exception.Timeout,
        dns.resolver.NoResolverConfiguration,
        dns.resolver.NoNameservers,
    ) as exc:
        raise DnsTimeoutError(f"DNS lookup failed for {name_text}") from exc
    if answer is None or getattr(answer, "rrset", True) is None:
        return []
    return [b"".join(rdata.strings) for rdata in answer]


def get_txt(name: bytes | str, timeout: float = 5) -> bytes | None:
    records = get_txt_records(name, timeout=timeout)
    return records[0] if records else None


def lookup_txt_records(
    dnsfunc: Callable[..., object], name: bytes, timeout: float
) -> list[bytes]:
    result = dnsfunc(name, timeout=timeout)
    if result is None:
        return []
    if isinstance(result, (bytes, str)):
        return [TxtRecord.to_bytes(result)]
    if not isinstance(result, (list, tuple)):
        raise TypeError("DNS callback must return bytes, str, list, tuple, or None")
    return [TxtRecord.to_bytes(item) for item in result]
