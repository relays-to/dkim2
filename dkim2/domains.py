import re
from email.headerregistry import HeaderRegistry

import idna

from .canonicalization import header_name
from .taglist import header_field_value_bytes

FROM_OK = "ok"
FROM_NONE = "none"
FROM_MANY = "many"
FROM_LITERAL = "literal"

_DOMAIN_LABEL = re.compile(
    r"[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?"
)


def normalize_domain(domain: str) -> str:
    value = domain.strip()
    if not value:
        return ""
    if value.startswith("[") and value.endswith("]"):
        return value.lower()
    try:
        encoded = idna.encode(value, uts46=True, std3_rules=True)
    except idna.IDNAError:
        return ""
    return encoded.decode("ascii").rstrip(".").lower()


to_alabel = normalize_domain


def valid_domain(value: str, *, allow_trailing_dot: bool = True) -> bool:
    if not value:
        return False
    candidate = value[:-1] if allow_trailing_dot and value.endswith(".") else value
    if not candidate or len(candidate) > 253:
        return False
    return all(_DOMAIN_LABEL.fullmatch(label) for label in candidate.split("."))


def _domain_candidate(value: str) -> str | None:
    text = value.strip()
    if "<" in text and text.endswith(">"):
        text = text[text.rfind("<") + 1 : -1].strip()
    if not text:
        return None
    if "@" in text:
        text = text.rpartition("@")[2].strip()
    if not text:
        return None
    if text.startswith("[") and text.endswith("]"):
        return None
    normalized = normalize_domain(text)
    return normalized or None


def relaxed_match(first: str, second: str) -> bool:
    first_domain = _domain_candidate(first)
    second_domain = _domain_candidate(second)
    if first_domain is None or second_domain is None:
        return False
    return first_domain == second_domain or first_domain.endswith("." + second_domain)


def from_mailbox(headers: list[bytes]) -> tuple[str, str]:
    registry = HeaderRegistry()
    domains: list[str] = []
    for raw in headers:
        if header_name(raw) != b"from":
            continue
        value = header_field_value_bytes(raw).decode(
            "utf-8", errors="surrogateescape"
        )
        try:
            parsed = registry("From", value)
        except Exception:
            return FROM_NONE, ""
        if parsed.defects:
            return FROM_NONE, ""
        for address in parsed.addresses:
            domain = getattr(address, "domain", "") or ""
            domains.append(domain)
    if not domains:
        return FROM_NONE, ""
    if len(domains) > 1:
        return FROM_MANY, ""
    domain = domains[0].strip()
    if not domain:
        return FROM_NONE, ""
    if domain.startswith("[") and domain.endswith("]"):
        return FROM_LITERAL, ""
    normalized = normalize_domain(domain)
    if not normalized or not valid_domain(normalized, allow_trailing_dot=False):
        return FROM_NONE, ""
    return FROM_OK, normalized


def _unwrap_path(value: str) -> str | None:
    text = value.strip()
    if not (text.startswith("<") and text.endswith(">")):
        return None
    inner = text[1:-1]
    if inner.startswith("@") and ":" in inner:
        inner = inner.split(":", 1)[1]
    return inner


def _split_mailbox(value: str) -> tuple[str, str] | None:
    if "@" not in value:
        return None
    local, _separator, domain = value.rpartition("@")
    if not domain:
        return None
    return local, domain


def path_domain(path: str) -> str | None:
    inner = _unwrap_path(path)
    if inner is None:
        return None
    inner = inner.strip()
    if not inner:
        return None
    mailbox = _split_mailbox(inner)
    if mailbox is None:
        return None
    domain = mailbox[1].strip()
    if not domain or (domain.startswith("[") and domain.endswith("]")):
        return None
    normalized = normalize_domain(domain)
    if not normalized or not valid_domain(normalized, allow_trailing_dot=False):
        return None
    return normalized


def envelope_address_equal(first: str, second: str) -> bool:
    first_inner = _unwrap_path(first)
    second_inner = _unwrap_path(second)
    if first_inner is None:
        first_inner = first.strip()
    if second_inner is None:
        second_inner = second.strip()
    if not first_inner or not second_inner:
        return first_inner == second_inner
    first_mailbox = _split_mailbox(first_inner)
    second_mailbox = _split_mailbox(second_inner)
    if first_mailbox is None or second_mailbox is None:
        return first_inner == second_inner
    first_local, first_domain = first_mailbox
    second_local, second_domain = second_mailbox
    first_normalized = normalize_domain(first_domain)
    second_normalized = normalize_domain(second_domain)
    return (
        first_local == second_local
        and first_normalized != ""
        and first_normalized == second_normalized
    )
