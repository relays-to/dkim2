"""DKIM2 signing and verification."""

from .canonicalization import (
    blank_signature_values,
    canonicalize_header_field,
    canonicalize_signature_header,
    compute_body_hash,
    compute_header_hash,
    header_name,
    malformed_header,
    parse_message,
    should_exclude_header,
)
from .dns import get_txt, get_txt_records, lookup_txt_records
from .domains import (
    FROM_LITERAL,
    FROM_MANY,
    FROM_NONE,
    FROM_OK,
    envelope_address_equal,
    from_mailbox,
    normalize_domain,
    path_domain,
    relaxed_match,
    to_alabel,
    valid_domain,
)
from .exceptions import (
    AuthresNotFoundError,
    DKIMException,
    DNSTempError,
    DnsTimeoutError,
    DuplicateTag,
    InternalError,
    InvalidRecipeJsonError,
    InvalidRecipeStepError,
    InvalidTagSpec,
    InvalidTagValueList,
    KeyFormatError,
    KeyRecordError,
    MessageFormatError,
    NaClNotFoundError,
    ParameterError,
    RecipeError,
    UnknownKeyTypeError,
    ValidationError,
)
from .keys import (
    MIN_RSA_BITS,
    SIGNATURE_ALGORITHMS,
    classify_hash_algorithm,
    classify_signature_algorithm,
    evaluate_pk,
    fetch_public_key,
    load_pk_from_dns,
    load_private_key,
    lookup_public_key,
    parse_key_record,
    parse_public_key_record,
)
from .recipes import (
    ParsedRecipes,
    build_recipe,
    decode_recipes,
    encode_recipe,
    reconstruct_body,
    reconstruct_headers,
)
from .signing import DKIM, DKIM2, dkim_sign, sign, to_rfc5321_path
from .taglist import (
    get_default_logger,
    get_linesep,
    parse_tag_value,
)
from .verification import VerifyResult, dkim_verify, verify, verify_result

try:
    from . import _version
except ImportError:
    __version__ = "0.0.0"
    VERSION = (0, 0, 0)
else:
    __version__ = _version.version
    VERSION = _version.version_tuple

Relaxed = b"relaxed"
Simple = b"simple"
CV_Pass = b"pass"
CV_Fail = b"fail"
CV_None = b"none"
USE_ASYNC = False

__all__ = [
    "DKIM",
    "DKIM2",
    "FROM_LITERAL",
    "FROM_MANY",
    "FROM_NONE",
    "FROM_OK",
    "MIN_RSA_BITS",
    "SIGNATURE_ALGORITHMS",
    "USE_ASYNC",
    "VERSION",
    "AuthresNotFoundError",
    "CV_Fail",
    "CV_None",
    "CV_Pass",
    "DKIMException",
    "DNSTempError",
    "DnsTimeoutError",
    "DuplicateTag",
    "InternalError",
    "InvalidRecipeJsonError",
    "InvalidRecipeStepError",
    "InvalidTagSpec",
    "InvalidTagValueList",
    "KeyFormatError",
    "KeyRecordError",
    "MessageFormatError",
    "NaClNotFoundError",
    "ParameterError",
    "ParsedRecipes",
    "RecipeError",
    "Relaxed",
    "Simple",
    "UnknownKeyTypeError",
    "ValidationError",
    "VerifyResult",
    "__version__",
    "blank_signature_values",
    "build_recipe",
    "canonicalize_header_field",
    "canonicalize_signature_header",
    "classify_hash_algorithm",
    "classify_signature_algorithm",
    "compute_body_hash",
    "compute_header_hash",
    "decode_recipes",
    "dkim_sign",
    "dkim_verify",
    "encode_recipe",
    "envelope_address_equal",
    "evaluate_pk",
    "fetch_public_key",
    "from_mailbox",
    "get_default_logger",
    "get_linesep",
    "get_txt",
    "get_txt_records",
    "header_name",
    "load_pk_from_dns",
    "load_private_key",
    "lookup_public_key",
    "lookup_txt_records",
    "malformed_header",
    "normalize_domain",
    "parse_key_record",
    "parse_message",
    "parse_public_key_record",
    "parse_tag_value",
    "path_domain",
    "reconstruct_body",
    "reconstruct_headers",
    "relaxed_match",
    "should_exclude_header",
    "sign",
    "to_alabel",
    "to_rfc5321_path",
    "valid_domain",
    "verify",
    "verify_result",
]
