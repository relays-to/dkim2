import pytest

from dkim2 import (
    DomainName,
    EnvelopePath,
    FromMailbox,
    FromMailboxStatus,
    MailboxAddress,
    ParameterError,
)


def test_domain_clean_normalizes_and_encodes_idna() -> None:
    assert DomainName.clean(" Example.COM. ") == "example.com"
    assert DomainName.clean("bücher.example") == "xn--bcher-kva.example"


def test_domain_clean_rejects_missing_and_invalid() -> None:
    with pytest.raises(ValueError, match="missing domain"):
        DomainName.clean("  ")
    with pytest.raises(ValueError, match="invalid domain"):
        DomainName.clean("bad domain")


def test_domain_validation_and_parsing() -> None:
    assert DomainName.is_valid("example.com.")
    assert not DomainName.is_valid("example..com")
    assert not DomainName.is_valid("")
    assert DomainName.parse("Example.com.") == "example.com"
    with pytest.raises(ValueError, match="trailing dot"):
        DomainName.parse("example.com.", allow_trailing_dot=False)


def test_remove_comments_handles_nesting_and_quotes() -> None:
    assert DomainName.remove_comments("a(b)c") == "ac"
    assert DomainName.remove_comments("a(b(c)d)e") == "ae"
    assert DomainName.remove_comments('a"(b)"c') == 'a"(b)"c'
    assert DomainName.remove_comments("a\\(b)") == "a\\(b)"


def test_parse_candidate_extracts_domain() -> None:
    assert DomainName.parse_candidate("Name <user@Example.COM>") == "example.com"
    assert DomainName.parse_candidate("user@example.com (comment)") == "example.com"
    with pytest.raises(ValueError, match="domain literal"):
        DomainName.parse_candidate("[127.0.0.1]")


def test_domain_matches_subdomains() -> None:
    assert DomainName.matches("a.example.com", "example.com")
    assert not DomainName.matches("example.org", "example.com")
    assert not DomainName.matches("bad domain", "example.com")


def test_from_mailbox_parse() -> None:
    status, domain = FromMailbox.parse([b"From: Alice <alice@Example.COM>"])
    assert status == FromMailboxStatus.OK
    assert domain == "example.com"
    assert FromMailbox.parse([b"From: a@example.com", b"From: b@example.org"]) == (
        FromMailboxStatus.MANY,
        "",
    )
    assert FromMailbox.parse([b"From: a@[127.0.0.1]"]) == (
        FromMailboxStatus.LITERAL,
        "",
    )
    assert FromMailbox.parse([b"From: broken("]) == (FromMailboxStatus.NONE, "")
    assert FromMailbox.parse([b"Subject: none"]) == (FromMailboxStatus.NONE, "")


def test_mailbox_address_parse() -> None:
    assert MailboxAddress.parse("user@example.com") == ("user", "example.com")
    with pytest.raises(ValueError, match="missing at sign"):
        MailboxAddress.parse("user")
    with pytest.raises(ValueError, match="invalid mailbox"):
        MailboxAddress.parse("@example.com")


def test_envelope_path_unwrap_and_validity() -> None:
    assert EnvelopePath.unwrap("<@a,@b:user@example.com>") == "user@example.com"
    with pytest.raises(ValueError, match="invalid envelope path"):
        EnvelopePath.unwrap("user@example.com")
    assert EnvelopePath.is_valid("<>", allow_null=True)
    assert not EnvelopePath.is_valid("<>")
    assert EnvelopePath.is_valid("<user@example.com>")
    assert EnvelopePath.is_valid("<user@[127.0.0.1]>")
    assert not EnvelopePath.is_valid("<user@bad domain>")


def test_envelope_path_get_domain_and_to_rfc5321() -> None:
    assert EnvelopePath.get_domain("<user@Example.com>") == "example.com"
    assert EnvelopePath.to_rfc5321("user@Example.COM") == "<user@example.com>"
    assert EnvelopePath.to_rfc5321("") == "<>"
    with pytest.raises(ValueError, match="domain literal"):
        EnvelopePath.get_domain("<user@[127.0.0.1]>")
    with pytest.raises(ParameterError, match="must not be empty"):
        EnvelopePath.to_rfc5321("", allow_null=False)
    with pytest.raises(ParameterError, match="must not be null"):
        EnvelopePath.to_rfc5321("<>", allow_null=False)
    with pytest.raises(ParameterError, match="invalid mailbox"):
        EnvelopePath.to_rfc5321("invalid")


def test_addresses_equal() -> None:
    assert EnvelopePath.addresses_equal("<a@EXAMPLE.com>", "a@example.com")
    assert EnvelopePath.addresses_equal("<>", "", allow_null=True)
    assert not EnvelopePath.addresses_equal("<>", "")
    assert not EnvelopePath.addresses_equal("bad", "bad")
