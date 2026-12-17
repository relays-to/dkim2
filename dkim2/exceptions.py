class DKIMException(Exception):
    pass


class InternalError(DKIMException):
    pass


class KeyFormatError(DKIMException):
    pass


class MessageFormatError(DKIMException):
    pass


class ParameterError(DKIMException):
    pass


class ValidationError(DKIMException):
    pass


class DnsTimeoutError(DKIMException):
    pass


class AuthresNotFoundError(DKIMException):
    pass


class NaClNotFoundError(DKIMException):
    pass


class UnknownKeyTypeError(DKIMException):
    pass


class KeyRecordError(KeyFormatError):
    def __init__(self, what: str) -> None:
        super().__init__(what)
        self.what = what


class InvalidTagValueList(DKIMException):
    pass


class InvalidTagSpec(InvalidTagValueList):
    pass


class DuplicateTag(InvalidTagValueList):
    pass


class RecipeError(ValidationError):
    pass


class InvalidRecipeJsonError(RecipeError):
    pass


class InvalidRecipeComplexityError(RecipeError):
    pass


class InvalidRecipeStepError(RecipeError):
    def __init__(self, path: str) -> None:
        super().__init__(path)
        self.path = path


DNSTempError = DnsTimeoutError
