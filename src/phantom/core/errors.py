class PhantomError(Exception):
    """Base for all PHANTOM errors."""


class DatabaseError(PhantomError): ...


class AuthError(PhantomError): ...


class PolicyDenied(PhantomError):
    def __init__(self, message: str, reasons: list[str] | None = None):
        super().__init__(message)
        self.reasons = reasons or [message]


class ExecutorHalted(PhantomError):
    """Emergency stop is active; no execution until explicitly resumed."""


class ModelUnavailable(PhantomError): ...


class ValidationFailed(PhantomError): ...


class NotFound(PhantomError): ...
