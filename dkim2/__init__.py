"""DKIM2 signing and verification."""

from .canonicalization import (
    MessageCanonicalizer,
    blank_signature_values,
    calculate_body_hash,
    calculate_header_hash,
    canonicalize_header_field,
    canonicalize_signature_header,
    get_header_name,
    has_malformed_header,
    has_malformed_header_field,
    is_header_hashed,
    parse_message,
)
from .dns import TxtRecord, get_txt, get_txt_records, lookup_txt_records
from .domains import DomainName, EnvelopePath, FromMailbox, MailboxAddress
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
    DnsJsonKeySource,
    KeyLoader,
    KeyPolicy,
    KeyRecord,
    KeyRecordSet,
    SignatureCipher,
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
    RecipeBuilder,
    RecipeCodec,
    RecipeDocument,
    RecipeReconstructor,
    build_recipe,
    decode_recipes,
    encode_recipe,
    reconstruct_body,
    reconstruct_headers,
)
from .signing import DKIM, DKIM2, MessageSigner, dkim_sign, sign
from .taglist import TagList, get_default_logger, get_linesep, parse_tag_value
from .verification import (
    VerificationPolicy,
    Verifier,
    VerifyResult,
    dkim_verify,
    verify,
    verify_result,
)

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
    "USE_ASYNC",
    "VERSION",
    "AuthresNotFoundError",
    "CV_Fail",
    "CV_None",
    "CV_Pass",
    "DKIMException",
    "DNSTempError",
    "DnsJsonKeySource",
    "DnsTimeoutError",
    "DomainName",
    "DuplicateTag",
    "EnvelopePath",
    "FromMailbox",
    "InternalError",
    "InvalidRecipeJsonError",
    "InvalidRecipeStepError",
    "InvalidTagSpec",
    "InvalidTagValueList",
    "KeyFormatError",
    "KeyLoader",
    "KeyPolicy",
    "KeyRecord",
    "KeyRecordError",
    "KeyRecordSet",
    "MailboxAddress",
    "MessageCanonicalizer",
    "MessageFormatError",
    "MessageSigner",
    "NaClNotFoundError",
    "ParameterError",
    "RecipeBuilder",
    "RecipeCodec",
    "RecipeDocument",
    "RecipeError",
    "RecipeReconstructor",
    "Relaxed",
    "SignatureCipher",
    "Simple",
    "TagList",
    "TxtRecord",
    "UnknownKeyTypeError",
    "ValidationError",
    "VerificationPolicy",
    "Verifier",
    "VerifyResult",
    "__version__",
    "blank_signature_values",
    "build_recipe",
    "calculate_body_hash",
    "calculate_header_hash",
    "canonicalize_header_field",
    "canonicalize_signature_header",
    "classify_hash_algorithm",
    "classify_signature_algorithm",
    "decode_recipes",
    "dkim_sign",
    "dkim_verify",
    "encode_recipe",
    "evaluate_pk",
    "fetch_public_key",
    "get_default_logger",
    "get_header_name",
    "get_linesep",
    "get_txt",
    "get_txt_records",
    "has_malformed_header",
    "has_malformed_header_field",
    "is_header_hashed",
    "load_pk_from_dns",
    "load_private_key",
    "lookup_public_key",
    "lookup_txt_records",
    "parse_key_record",
    "parse_message",
    "parse_public_key_record",
    "parse_tag_value",
    "reconstruct_body",
    "reconstruct_headers",
    "sign",
    "verify",
    "verify_result",
]
