"""Public smoke tests for OpenID4VP request and response handling."""

from __future__ import annotations

import json

import pytest

from oid4vp import (
    b64url_encode,
    build_submission,
    flatten_descriptors,
    parse_request,
    resolve_client_id,
    verify_response,
)

ISS = "https://issuer.example"
AUD = "https://verifier.example"
NONCE = "nonce-1"

DEGREE = {
    "id": "degree",
    "format": "jwt_vc_json",
    "constraints": {
        "fields": [
            {
                "path": ["$.vc.type"],
                "filter": {
                    "type": "array",
                    "const": ["VerifiableCredential", "UniversityDegreeCredential"],
                },
            },
            {
                "path": ["$.vc.credentialSubject.degree.name"],
                "filter": {"type": "string", "pattern": "[A-Za-z][A-Za-z ]+"},
            },
        ]
    },
}


def sign(payload, header=None):
    head = header or {"alg": "ES256", "typ": "JWT"}
    first = b64url_encode(json.dumps(head, sort_keys=True, separators=(",", ":")).encode())
    second = b64url_encode(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode())
    return first + "." + second + "." + b64url_encode(b"signature")


def definition(*descriptors):
    return {"id": "pd-1", "input_descriptors": list(descriptors)}


def degree_claims():
    return {
        "iss": ISS,
        "sub": "did:example:holder",
        "nonce": NONCE,
        "aud": AUD,
        "vc": {
            "type": ["VerifiableCredential", "UniversityDegreeCredential"],
            "credentialSubject": {"degree": {"name": "BSc Computer Science"}},
        },
    }


def request_claims(**overrides):
    claims = {
        "client_id": AUD,
        "nonce": NONCE,
        "response_type": "vp_token",
        "response_mode": "direct_post",
        "presentation_definition": definition(DEGREE),
    }
    claims.update(overrides)
    return claims


def policy_for(definition_object, **overrides):
    policy = {
        "presentation_definition": definition_object,
        "definition_id": "pd-1",
        "nonce": NONCE,
        "aud": AUD,
    }
    policy.update(overrides)
    return policy


def single_response(claims, definition_object=None, **submission_overrides):
    definition_object = definition_object or definition(DEGREE)
    tokens = {"degree": [sign(claims)]}
    submission = build_submission(definition_object, tokens)
    submission.update(submission_overrides)
    return {"vp_token": tokens, "presentation_submission": submission}


def test_request_object_is_normalised_and_query_mode_is_refused():
    parsed = parse_request(sign(request_claims()))

    assert parsed["client_id"] == AUD
    assert parsed["response_mode"] == "direct_post"
    assert [item["id"] for item in parsed["descriptors"]] == ["degree"]
    assert parsed["descriptors"][0]["fields"][0]["path"] == "$.vc.type"

    with pytest.raises(ValueError) as error:
        parse_request(sign(request_claims(response_mode="query")))
    assert getattr(error.value, "reason", None) == "request"


def test_client_identifier_schemes_are_strict():
    assert resolve_client_id("https://verifier.example")["scheme"] == "https"
    assert resolve_client_id("redirect_uri:https://verifier.example/cb")["scheme"] == "redirect_uri"
    assert resolve_client_id("x509_hash:" + b64url_encode(b"h" * 32))["scheme"] == "x509_hash"
    assert (
        resolve_client_id("decentralized_identifier:did:web:verifier.example")["scheme"]
        == "decentralized_identifier"
    )

    with pytest.raises(ValueError):
        resolve_client_id("redirect_uri:http://verifier.example/cb")
    with pytest.raises(ValueError):
        resolve_client_id("custom:opaque-value")


def test_single_credential_presentation_is_accepted():
    definition_object = definition(DEGREE)
    response = single_response(degree_claims(), definition_object)

    result = verify_response(response, policy_for(definition_object))

    assert result["ok"] is True
    assert result["reason"] is None
    assert result["stage"] == "emit"
    shown = result["credentials"]["degree"]
    assert shown["vc"]["credentialSubject"]["degree"]["name"] == "BSc Computer Science"


def test_pattern_must_cover_the_whole_value():
    claims = degree_claims()
    claims["vc"]["credentialSubject"]["degree"]["name"] = "BSc Computer Science!"
    definition_object = definition(DEGREE)

    result = verify_response(single_response(claims, definition_object), policy_for(definition_object))

    assert result["ok"] is False
    assert result["reason"] == "unsatisfied"
    assert result["stage"] == "descriptor"
    assert result["credentials"] is None


def test_definition_structure_is_enforced():
    with pytest.raises(ValueError):
        flatten_descriptors(definition(DEGREE, DEGREE))

    two_paths = {
        "id": "any",
        "constraints": {"fields": [{"path": ["$.a", "$.b"], "filter": {"type": "string"}}]},
    }
    with pytest.raises(ValueError):
        flatten_descriptors(definition(two_paths))

    with pytest.raises(ValueError):
        flatten_descriptors({"id": "pd-1", "input_descriptors": []})