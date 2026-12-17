import re
from email.headerregistry import HeaderRegistry

import idna

from .canonicalization import MessageCanonicalizer
from .exceptions import ParameterError
from .taglist import TagList


class DomainName:
    LABEL_PATTERN = re.compile(r"[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?")

    @classmethod
    def clean(cls, domain: str) -> str:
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

    @classmethod
    def is_valid(cls, value: str, *, allow_trailing_dot: bool = True) -> bool:
        if not value:
            return False
        candidate = value[:-1] if allow_trailing_dot and value.endswith(".") else value
        if not candidate or len(candidate) > 253:
            return False
        return all(cls.LABEL_PATTERN.fullmatch(label) for label in candidate.split("."))

    @classmethod
    def parse_candidate(cls, value: str) -> str | None:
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
        normalized = cls.clean(text)
        return normalized or None

    @classmethod
    def matches(cls, first: str, second: str) -> bool:
        first_domain = cls.parse_candidate(first)
        second_domain = cls.parse_candidate(second)
        if first_domain is None or second_domain is None:
            return False
        return first_domain == second_domain or first_domain.endswith(
            "." + second_domain
        )


class FromMailbox:
    OK = "ok"
    NONE = "none"
    MANY = "many"
    LITERAL = "literal"

    @classmethod
    def parse(cls, headers: list[bytes]) -> tuple[str, str]:
        registry = HeaderRegistry()
        domains: list[str] = []
        for raw in headers:
            if MessageCanonicalizer.get_header_name(raw) != b"from":
                continue
            value = TagList.get_header_value(raw).decode(
                "utf-8", errors="surrogateescape"
            )
            try:
                parsed = registry("From", value)
            except Exception:
                return cls.NONE, ""
            if parsed.defects:
                return cls.NONE, ""
            for address in parsed.addresses:
                domain = getattr(address, "domain", "") or ""
                domains.append(domain)
        if not domains:
            return cls.NONE, ""
        if len(domains) > 1:
            return cls.MANY, ""
        domain = domains[0].strip()
        if not domain:
            return cls.NONE, ""
        if domain.startswith("[") and domain.endswith("]"):
            return cls.LITERAL, ""
        normalized = DomainName.clean(domain)
        if not normalized or not DomainName.is_valid(
            normalized, allow_trailing_dot=False
        ):
            return cls.NONE, ""
        return cls.OK, normalized


class MailboxAddress:
    @classmethod
    def parse(cls, value: str) -> tuple[str, str] | None:
        if "@" not in value:
            return None
        local, _separator, domain = value.rpartition("@")
        if not domain:
            return None
        return local, domain


class EnvelopePath:
    @classmethod
    def unwrap(cls, value: str) -> str | None:
        text = value.strip()
        if not (text.startswith("<") and text.endswith(">")):
            return None
        inner = text[1:-1]
        if inner.startswith("@") and ":" in inner:
            inner = inner.split(":", 1)[1]
        return inner

    @classmethod
    def get_domain(cls, path: str) -> str | None:
        inner = cls.unwrap(path)
        if inner is None:
            return None
        inner = inner.strip()
        if not inner:
            return None
        mailbox = MailboxAddress.parse(inner)
        if mailbox is None:
            return None
        domain = mailbox[1].strip()
        if not domain or (domain.startswith("[") and domain.endswith("]")):
            return None
        normalized = DomainName.clean(domain)
        if not normalized or not DomainName.is_valid(
            normalized, allow_trailing_dot=False
        ):
            return None
        return normalized

    @classmethod
    def to_rfc5321(cls, address: str) -> str:
        text = address.strip()
        if not text or text == "<>":
            return "<>"
        if text.startswith("<") and text.endswith(">"):
            inner = text[1:-1].strip()
        else:
            inner = text
        mailbox = MailboxAddress.parse(inner)
        if mailbox is not None:
            local, domain = mailbox
            if not domain or (domain.startswith("[") and not domain.endswith("]")):
                raise ParameterError(f"invalid domain: {domain}")
            if not domain.startswith("["):
                normalized = DomainName.clean(domain)
                if not normalized or not DomainName.is_valid(
                    normalized, allow_trailing_dot=False
                ):
                    raise ParameterError(f"invalid domain: {domain}")
                inner = local + "@" + normalized
        return f"<{inner}>"

    @classmethod
    def addresses_equal(cls, first: str, second: str) -> bool:
        first_inner = cls.unwrap(first)
        second_inner = cls.unwrap(second)
        if first_inner is None:
            first_inner = first.strip()
        if second_inner is None:
            second_inner = second.strip()
        if not first_inner or not second_inner:
            return first_inner == second_inner
        first_mailbox = MailboxAddress.parse(first_inner)
        second_mailbox = MailboxAddress.parse(second_inner)
        if first_mailbox is None or second_mailbox is None:
            return first_inner == second_inner
        first_local, first_domain = first_mailbox
        second_local, second_domain = second_mailbox
        first_normalized = DomainName.clean(first_domain)
        second_normalized = DomainName.clean(second_domain)
        return (
            first_local == second_local
            and first_normalized != ""
            and first_normalized == second_normalized
        )
