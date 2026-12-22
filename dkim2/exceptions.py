from typing import Self


class DKIMError(Exception):
    pass


DKIMException = DKIMError


class InternalError(DKIMError):
    pass


class KeyFormatError(DKIMError):
    COULD_NOT_LOAD = "could not load private key"
    MISSING_PUBLIC_KEY = "missing public key"
    PRIVATE_KEY_MISMATCH = "private key does not match signature_algorithm"
    PUBLIC_KEY_NOT_ASCII = "public key record is not ASCII"
    RSA_EXPONENT = "RSA public exponent must be 65537"
    RSA_PEM_OR_DER = "RSA private key must be PEM or DER"
    MLDSA_UNAVAILABLE = "ML-DSA-44 is not available"

    @classmethod
    def missing_public_key(cls, name: object | None = None) -> Self:
        if name is None:
            return cls(cls.MISSING_PUBLIC_KEY)
        return cls(f"missing public key: {name}")

    @classmethod
    def rsa_key_too_short(cls, bits: int) -> Self:
        return cls(f"RSA key must be at least {bits} bits")


class MessageFormatError(DKIMError):
    MALFORMED_HEADER = "malformed header field"
    NO_MESSAGE = "no message set"


class ParameterError(DKIMError):
    EMPTY_ENVELOPE_PATH = "envelope path must not be empty"
    FIXED_CANONICALIZATION = "DKIM2 uses fixed canonicalization"
    FIXED_HEADER_SELECTION = "DKIM2 signs all relevant headers"
    INVALID_NONCE = "invalid nonce"
    LINESEP_NOT_ASCII = "linesep must be ASCII"
    LINESEP_NOT_CRLF = "linesep must be CRLF or LF"
    LINESEP_WRONG_TYPE = "linesep must be bytes or str"
    NEGATIVE_TIMESTAMP = "timestamp must not be negative"
    NO_HASH_ALGORITHMS = "at least one hash algorithm is required"
    NO_RECIPIENTS = "at least one recipient path is required"
    NULL_RECIPIENT_PATH = "recipient path must not be null"
    UNSUPPORTED_IDENTITY = "DKIM2 does not support identity"
    UNSUPPORTED_LENGTH = "DKIM2 does not support l="
    UNSUPPORTED_TLSRPT = "DKIM2 does not support tlsrpt"

    @classmethod
    def duplicate_hash_algorithm(cls, algorithm: object) -> Self:
        return cls(f"duplicate hash algorithm: {algorithm}")

    @classmethod
    def invalid_domain(cls, domain: object) -> Self:
        return cls(f"invalid domain: {domain}")

    @classmethod
    def invalid_flag(cls, flag: object) -> Self:
        return cls(f"invalid flag: {flag}")

    @classmethod
    def invalid_mailbox(cls, mailbox: object) -> Self:
        return cls(f"invalid mailbox: {mailbox}")

    @classmethod
    def invalid_value(cls, name: str, value: object) -> Self:
        return cls(f"invalid {name}: {value}")

    @classmethod
    def must_be_bytes_or_str(cls, name: str) -> Self:
        return cls(f"{name} must be bytes or str")

    @classmethod
    def must_be_utf8(cls, name: str) -> Self:
        return cls(f"{name} must be valid UTF-8")

    @classmethod
    def unsupported_hash_algorithm(cls, algorithm: object) -> Self:
        return cls(f"unsupported hash algorithm: {algorithm}")

    @classmethod
    def unsupported_signature_algorithm(cls, algorithm: object) -> Self:
        return cls(f"unsupported signature algorithm: {algorithm}")


class ValidationError(DKIMError):
    CHAIN_CHANGED = "existing DKIM2 chain changed"
    CHAIN_INCOMPLETE = "existing DKIM2 chain is incomplete"
    CHAIN_MUST_BE_VERIFIED = "existing DKIM2 chain must be verified before signing"
    MISSING_MESSAGE_INSTANCE = "message has no Message-Instance header"

    @classmethod
    def chain_not_verified(cls, status: object, message: str) -> Self:
        return cls(
            f"existing DKIM2 chain is not verified: {status}: {message}",
        )

    @classmethod
    def invalid_header_tag(cls, tag: str) -> Self:
        return cls(f"existing DKIM2 header has invalid {tag}=")

    @classmethod
    def missing_header_tag(cls, tag: str) -> Self:
        return cls(f"existing DKIM2 header is missing {tag}=")


class DnsTimeoutError(DKIMError):
    @classmethod
    def for_name(cls, name: object) -> Self:
        return cls(f"DNS lookup failed for {name}")


class AuthresNotFoundError(DKIMError):
    pass


class NaClNotFoundError(DKIMError):
    pass


class UnknownKeyTypeError(DKIMError):
    pass


class KeyRecordError(KeyFormatError):
    ALGORITHM_MISMATCH = "algorithm mismatch"
    HAS_BEEN_REVOKED = "has been revoked"
    HAS_MULTIPLE_RECORDS = "has multiple records"
    HAS_SYNTAX_ERROR = "has a syntax error"
    IS_MALFORMED = "is malformed"
    IS_UNAVAILABLE = "is unavailable"
    TOO_SHORT = "too short"

    def __init__(self, what: str) -> None:
        super().__init__(what)
        self.what = what


class InvalidTagValueListError(DKIMError):
    pass


InvalidTagValueList = InvalidTagValueListError


class InvalidTagSpecError(InvalidTagValueListError):
    pass


InvalidTagSpec = InvalidTagSpecError


class DuplicateTagError(InvalidTagValueListError):
    pass


DuplicateTag = DuplicateTagError


class KeyRecordNotFoundError(KeyError):
    def __init__(self) -> None:
        super().__init__("No key record")


class RecipeError(ValidationError):
    pass


class InvalidRecipeJsonError(RecipeError):
    HEADER_NAME_NOT_ASCII = "header name is not ASCII"
    HEADER_VALUE_CRLF = "header value contains CR or LF"
    INVALID_UTF8 = "invalid UTF-8"
    RECIPE_LITERAL_CRLF = "recipe literal contains CR or LF"


class InvalidRecipeComplexityError(RecipeError):
    NESTED_TOO_DEEPLY = "JSON is nested too deeply"


class InvalidRecipeStepError(RecipeError):
    HEADERS = "h"
    ROOT = "root"

    def __init__(self, path: str) -> None:
        super().__init__(path)
        self.path = path

    @classmethod
    def for_header(cls, name: str) -> Self:
        return cls(f"h.{name}")

    @classmethod
    def for_step(cls, path: str, index: int) -> Self:
        return cls(f"{path}[{index}]")


class DomainValueError(ValueError):
    DOMAIN_LITERAL = "domain literal"
    INVALID_DOMAIN = "invalid domain"
    INVALID_ENVELOPE_PATH = "invalid envelope path"
    INVALID_MAILBOX = "invalid mailbox"
    MISSING_AT_SIGN = "missing at sign"
    MISSING_DOMAIN = "missing domain"
    TRAILING_DOT = "trailing dot is not allowed"


class TagValueError(ValueError):
    EMPTY_BASE64 = "empty base64 value"
    FOLDING_WHITESPACE = "folding whitespace is not allowed"
    INVALID_BASE64 = "invalid base64 value"
    INVALID_TAG_NAME = "invalid tag name"
    INVALID_TAG_SPEC = "invalid tag spec"
    INVALID_TAG_VALUE = "invalid tag value"
    NON_CANONICAL_BASE64 = "non-canonical base64 value"


class KeyValueError(ValueError):
    INVALID_KEY_RECORD = "invalid key record"
    INVALID_KEY_RECORD_VERSION = "invalid key record version"


class RecipeValueError(ValueError):
    FRACTIONS = "JSON fractions, exponents, and constants are not allowed"
    INVALID_UTF8_KEY = "JSON key is not valid UTF-8"
    LOWERCASE_KEYS = "JSON keys must be lowercase and unique"


class VerificationValueError(ValueError):
    INVALID_GROUP = "invalid group"
    INVALID_GROUP_ITEM = "invalid group item"
    INVALID_NUMBER = "invalid number"
    INVALID_PATH = "invalid path"
    INVALID_PATH_TAG = "invalid path tag"
    MISSING_NUMBER = "missing number"


class UnsupportedHashAlgorithmError(ValueError):
    def __init__(self, algorithm: str) -> None:
        super().__init__(f"unsupported hash algorithm: {algorithm}")


class DnsTypeError(TypeError):
    CALLBACK_TYPE = "DNS callback must return bytes, str, list, tuple, or None"
    JSON_DOMAIN = "DNS JSON domain entry must be a mapping"
    JSON_LABEL = "DNS JSON label entry must be a sequence"
    JSON_RECORD = "DNS JSON record must be a [type, value] pair"
    JSON_TXT = "DNS JSON TXT value must be a string or sequence"
    RECORD_TYPE = "DNS record must be bytes, str, or a sequence of them"
    UNSUPPORTED_SOURCE = "unsupported DNS source"


class DnspythonMissingError(RuntimeError):
    def __init__(self) -> None:
        super().__init__("dnspython is required for DNS lookups")


DNSTempError = DnsTimeoutError
