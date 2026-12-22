import re
from email.errors import MessageError
from email.headerregistry import HeaderRegistry
from enum import StrEnum

import idna

from .canonicalization import MessageCanonicalizer
from .exceptions import DomainValueError, ParameterError
from .taglist import TagList


class DomainName:
    LABEL_PATTERN = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")

    @classmethod
    def clean(cls, domain: str) -> str:
        value = domain.strip()
        if not value:
            raise DomainValueError(DomainValueError.MISSING_DOMAIN)
        if value.startswith("[") and value.endswith("]"):
            return value.lower()
        try:
            encoded = idna.encode(value, uts46=True, std3_rules=True)
        except idna.IDNAError as exc:
            raise DomainValueError(DomainValueError.INVALID_DOMAIN) from exc
        cleaned = encoded.decode("ascii").rstrip(".").lower()
        if not cleaned:
            raise DomainValueError(DomainValueError.INVALID_DOMAIN)
        return cleaned

    @classmethod
    def is_valid(cls, value: str, *, allow_trailing_dot: bool = True) -> bool:
        if not value:
            return False
        candidate = value[:-1] if allow_trailing_dot and value.endswith(".") else value
        if not candidate or len(candidate) > 253:
            return False
        return all(cls.LABEL_PATTERN.fullmatch(label) for label in candidate.split("."))

    @classmethod
    def parse(cls, value: str, *, allow_trailing_dot: bool = True) -> str:
        raw = value.strip()
        if not allow_trailing_dot and raw.endswith("."):
            raise DomainValueError(DomainValueError.TRAILING_DOT)
        cleaned = cls.clean(raw)
        if not cls.is_valid(cleaned, allow_trailing_dot=False):
            raise DomainValueError(DomainValueError.INVALID_DOMAIN)
        return cleaned

    @staticmethod
    def remove_comments(value: str) -> str:
        result: list[str] = []
        depth = 0
        in_quotes = False
        escaped = False
        for character in value:
            keep = True
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == '"' and depth == 0:
                in_quotes = not in_quotes
            elif not in_quotes and character == "(":
                depth += 1
                keep = False
            elif not in_quotes and character == ")" and depth > 0:
                depth -= 1
                keep = False
            if keep and depth == 0:
                result.append(character)
        return "".join(result)

    @classmethod
    def parse_candidate(cls, value: str) -> str:
        text = cls.remove_comments(value).strip()
        start = text.find("<")
        end = text.rfind(">")
        if start != -1 and end > start:
            text = text[start + 1 : end].strip()
        if not text:
            raise DomainValueError(DomainValueError.MISSING_DOMAIN)
        if "@" in text:
            text = text.rpartition("@")[2].strip()
        if not text:
            raise DomainValueError(DomainValueError.MISSING_DOMAIN)
        parts = text.split()
        if not parts:
            raise DomainValueError(DomainValueError.MISSING_DOMAIN)
        text = parts[0]
        if text.startswith("[") and text.endswith("]"):
            raise DomainValueError(DomainValueError.DOMAIN_LITERAL)
        return cls.clean(text)

    @classmethod
    def matches(cls, first: str, second: str) -> bool:
        try:
            first_domain = cls.parse_candidate(first)
            second_domain = cls.parse_candidate(second)
        except ValueError:
            return False
        return first_domain == second_domain or first_domain.endswith(
            "." + second_domain
        )


class FromMailboxStatus(StrEnum):
    OK = "ok"
    NONE = "none"
    MANY = "many"
    LITERAL = "literal"


class FromMailbox:
    @classmethod
    def parse(cls, headers: list[bytes]) -> tuple[FromMailboxStatus, str]:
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
            except ValueError, IndexError, AssertionError, MessageError:
                return FromMailboxStatus.NONE, ""
            if parsed.defects:
                return FromMailboxStatus.NONE, ""
            for address in parsed.addresses:
                domain = getattr(address, "domain", "") or ""
                domains.append(domain)
        if not domains:
            return FromMailboxStatus.NONE, ""
        if len(domains) > 1:
            return FromMailboxStatus.MANY, ""
        domain = domains[0].strip()
        if domain.startswith("[") and domain.endswith("]"):
            return FromMailboxStatus.LITERAL, ""
        try:
            normalized = DomainName.parse(domain, allow_trailing_dot=False)
        except ValueError:
            return FromMailboxStatus.NONE, ""
        return FromMailboxStatus.OK, normalized


class MailboxAddress:
    @classmethod
    def parse(cls, value: str) -> tuple[str, str]:
        text = value.strip()
        if "@" not in text:
            raise DomainValueError(DomainValueError.MISSING_AT_SIGN)
        local, _separator, domain = text.rpartition("@")
        if not local or not domain:
            raise DomainValueError(DomainValueError.INVALID_MAILBOX)
        return local, domain


class EnvelopePath:
    @classmethod
    def unwrap(cls, value: str) -> str:
        text = value.strip()
        if not (text.startswith("<") and text.endswith(">")):
            raise DomainValueError(DomainValueError.INVALID_ENVELOPE_PATH)
        inner = text[1:-1]
        if inner.startswith("@") and ":" in inner:
            inner = inner.split(":", 1)[1]
        return inner

    @classmethod
    def is_valid(cls, path: str, *, allow_null: bool = False) -> bool:
        try:
            inner = cls.unwrap(path).strip()
        except ValueError:
            return False
        if not inner:
            return allow_null
        try:
            _local, domain = MailboxAddress.parse(inner)
        except ValueError:
            return False
        if domain.startswith("[") and domain.endswith("]"):
            return True
        try:
            DomainName.parse(domain, allow_trailing_dot=False)
        except ValueError:
            return False
        return True

    @classmethod
    def get_domain(cls, path: str) -> str:
        inner = cls.unwrap(path).strip()
        if not inner:
            raise DomainValueError(DomainValueError.MISSING_DOMAIN)
        try:
            _local, domain = MailboxAddress.parse(inner)
        except ValueError as exc:
            raise DomainValueError(DomainValueError.INVALID_ENVELOPE_PATH) from exc
        domain = domain.strip()
        if domain.startswith("[") and domain.endswith("]"):
            raise DomainValueError(DomainValueError.DOMAIN_LITERAL)
        return DomainName.parse(domain, allow_trailing_dot=False)

    @classmethod
    def to_rfc5321(cls, address: str, *, allow_null: bool = True) -> str:
        text = address.strip()
        if not text:
            if allow_null:
                return "<>"
            raise ParameterError(ParameterError.EMPTY_ENVELOPE_PATH)
        if text == "<>":
            if allow_null:
                return "<>"
            raise ParameterError(ParameterError.NULL_RECIPIENT_PATH)
        try:
            inner = cls.unwrap(text).strip()
        except ValueError:
            inner = text
        try:
            local, domain = MailboxAddress.parse(inner)
        except ValueError as exc:
            raise ParameterError.invalid_mailbox(address) from exc
        if domain.startswith("[") and not domain.endswith("]"):
            raise ParameterError.invalid_domain(domain)
        if not domain.startswith("["):
            try:
                domain = DomainName.parse(domain, allow_trailing_dot=False)
            except ValueError as exc:
                raise ParameterError.invalid_domain(domain) from exc
        return f"<{local}@{domain}>"

    @classmethod
    def addresses_equal(
        cls, first: str, second: str, *, allow_null: bool = False
    ) -> bool:
        try:
            first_inner = cls.unwrap(first).strip()
        except ValueError:
            first_inner = first.strip()
        try:
            second_inner = cls.unwrap(second).strip()
        except ValueError:
            second_inner = second.strip()
        if not first_inner or not second_inner:
            return allow_null and first_inner == second_inner
        try:
            first_local, first_domain = MailboxAddress.parse(first_inner)
            second_local, second_domain = MailboxAddress.parse(second_inner)
            first_normalized = DomainName.parse(first_domain, allow_trailing_dot=False)
            second_normalized = DomainName.parse(
                second_domain, allow_trailing_dot=False
            )
        except ValueError:
            return False
        return first_local == second_local and first_normalized == second_normalized
