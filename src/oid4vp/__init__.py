"""Public interface for the sec7-openid4vp exercise."""

from .vp import (
    STAGES,
    b64url_decode,
    b64url_encode,
    build_submission,
    check_submission,
    flatten_descriptors,
    match_credential,
    parse_request,
    resolve_client_id,
    verify_response,
)

__all__ = [
    "STAGES",
    "b64url_decode",
    "b64url_encode",
    "build_submission",
    "check_submission",
    "flatten_descriptors",
    "match_credential",
    "parse_request",
    "resolve_client_id",
    "verify_response",
]