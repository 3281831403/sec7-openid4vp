"""OpenID for Verifiable Presentations: request parsing and response checks.

The module covers the verifier side of a same-device direct_post flow: request
object parsing, client identifier resolution, presentation definition
normalisation, submission mapping, credential matching and nonce binding.  The
checks run in a fixed order and the first failing stage decides the verdict.
"""

from __future__ import annotations

import base64
import binascii
import json
import re

_B64URL = re.compile(r"[A-Za-z0-9_-]+")
_DID_METHOD = re.compile(r"[a-z0-9_-]+")
_PATH = re.compile(r"^\$\.verifiableCredential\[(\d+)\]$")

_CLIENT_SCHEMES = (
    "redirect_uri:",
    "x509_hash:",
    "decentralized_identifier:",
    "verifier_attestation:",
)
_RESPONSE_MODES = ("direct_post", "direct_post.jwt", "fragment")
_FILTER_TYPES = ("array", "string", "number", "boolean", "object")
_FORMAT = "jwt_vc_json"

STAGES = ("definition", "shape", "submission", "credential", "descriptor", "binding", "emit")


class _Reject(ValueError):
    """ValueError carrying the pipeline stage and a stable reason name."""

    def __init__(self, reason, message, stage=None):
        super().__init__(message)
        self.reason = reason
        self.stage = stage or reason


def _bad(reason, message):
    return _Reject(reason, message)


def _text(value, label):
    if isinstance(value, (bytes, bytearray)):
        try:
            return bytes(value).decode("ascii")
        except UnicodeDecodeError as exc:
            raise _bad("malformed", f"{label} must be ascii") from exc
    if not isinstance(value, str):
        raise _bad("malformed", f"{label} must be text")
    return value


def b64url_encode(raw):
    """Encode bytes as unpadded base64url text."""
    if not isinstance(raw, (bytes, bytearray)):
        raise ValueError("bytes are required")
    return base64.urlsafe_b64encode(bytes(raw)).rstrip(b"=").decode("ascii")


def b64url_decode(text, label="segment"):
    """Decode one unpadded base64url segment, rejecting non canonical spellings."""
    value = _text(text, label)
    if not value or not _B64URL.fullmatch(value):
        raise _bad("malformed", f"{label} is not base64url")
    if len(value) % 4 == 1:
        raise _bad("malformed", f"{label} has an impossible length")
    try:
        raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except (binascii.Error, ValueError) as exc:
        raise _bad("malformed", f"{label} is not base64url") from exc
    if b64url_encode(raw) != value:
        raise _bad("malformed", f"{label} is not canonical")
    return raw


def _json_object(raw, label):
    try:
        decoded = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise _bad("malformed", f"{label} is not json") from exc
    if not isinstance(decoded, dict):
        raise _bad("malformed", f"{label} must be a json object")
    return decoded


def _https_url(value):
    if not isinstance(value, str):
        return False
    if not value.startswith("https://"):
        return False
    rest = value[len("https://") :]
    if not rest or rest.startswith("/"):
        return False
    if "#" in value or any(ch.isspace() for ch in value):
        return False
    host = rest.split("/", 1)[0]
    return bool(host) and "@" not in host and ".." not in host


def resolve_client_id(client_id, metadata=None):
    """Map a client identifier to its scheme and bare value."""
    if not isinstance(client_id, str) or not client_id:
        raise _bad("client-id", "client id must be text")
    if any(ch.isspace() for ch in client_id):
        raise _bad("client-id", "client id must not contain whitespace")
    for prefix in _CLIENT_SCHEMES:
        if not client_id.startswith(prefix):
            continue
        value = client_id[len(prefix) :]
        if not value:
            raise _bad("client-id", "client id scheme value is empty")
        if prefix == "redirect_uri:":
            if not _https_url(value):
                raise _bad("client-id", "redirect uri must be an https url")
            return {"scheme": "redirect_uri", "value": value}
        if prefix == "x509_hash:":
            if len(b64url_decode(value, "x509 hash")) != 32:
                raise _bad("client-id", "x509 hash must be a sha-256 digest")
            return {"scheme": "x509_hash", "value": value}
        if prefix == "decentralized_identifier:":
            # A did needs a non empty method segment and a method specific id.
            if not value.startswith("did:"):
                raise _bad("client-id", "decentralized identifier must be a did")
            method, _, method_id = value[len("did:") :].partition(":")
            if not _DID_METHOD.fullmatch(method) or not method_id:
                raise _bad("client-id", "decentralized identifier must be a did")
            return {"scheme": "decentralized_identifier", "value": value}
        # A verifier attestation is a three segment compact jwt with no gaps.
        segments = value.split(".")
        if len(segments) != 3 or any(not segment for segment in segments):
            raise _bad("client-id", "verifier attestation must be a jwt")
        for segment in segments:
            b64url_decode(segment, "verifier attestation segment")
        return {"scheme": "verifier_attestation", "value": value}
    # Unknown prefixes are rejected; a bare https url is a pre-registered client.
    if not _https_url(client_id):
        raise _bad("client-id", "client id must be an https url")
    return {"scheme": "https", "value": client_id}


def _read_path(document, path):
    if not isinstance(path, str) or not path.startswith("$"):
        raise _bad("definition", "field path must start at the root")
    rest = path[1:]
    if rest.startswith("."):
        rest = rest[1:]
    cursor = document
    if not rest:
        return cursor
    for token in rest.split("."):
        if not token:
            raise _bad("definition", "field path has an empty segment")
        name, bracket, index = token.partition("[")
        if name:
            if not isinstance(cursor, dict) or name not in cursor:
                raise _bad("descriptor", "field path does not resolve")
            cursor = cursor[name]
        if bracket:
            if not index.endswith("]") or not index[:-1].isdigit():
                raise _bad("definition", "field path index is malformed")
            position = int(index[:-1])
            if not isinstance(cursor, list) or position >= len(cursor):
                raise _bad("descriptor", "field path index does not resolve")
            cursor = cursor[position]
    return cursor


def _json_equal(left, right):
    """Strict JSON equality: a boolean never compares equal to a number."""
    if isinstance(left, bool) or isinstance(right, bool):
        return isinstance(left, bool) and isinstance(right, bool) and left == right
    if isinstance(left, (int, float)) and isinstance(right, (int, float)):
        return left == right
    if type(left) is not type(right):
        return False
    return left == right


def _check_filter_spec(spec):
    """Validate a constraint filter while the definition is normalised."""
    if not isinstance(spec, dict):
        raise _bad("definition", "field filter must be an object")
    wanted = spec.get("type")
    if wanted is not None and wanted not in _FILTER_TYPES:
        raise _bad("definition", "unsupported filter type")
    if "enum" in spec and not isinstance(spec["enum"], list):
        raise _bad("definition", "field enum must be an array")
    if "pattern" in spec:
        if not isinstance(spec["pattern"], str):
            raise _bad("definition", "field pattern must be text")
        try:
            re.compile(spec["pattern"])
        except re.error as exc:
            raise _bad("definition", "field pattern is not a regex") from exc
    if "minimum" in spec and (
        isinstance(spec["minimum"], bool) or not isinstance(spec["minimum"], (int, float))
    ):
        raise _bad("definition", "field minimum must be a number")


def _check_filter(value, spec):
    wanted = spec.get("type")
    if wanted is not None:
        if wanted == "array":
            if not isinstance(value, list):
                return False
        elif wanted == "string":
            if not isinstance(value, str):
                return False
        elif wanted == "number":
            # bool is a subclass of int but must never count as a number.
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                return False
        elif wanted == "boolean":
            if not isinstance(value, bool):
                return False
        elif wanted == "object":
            if not isinstance(value, dict):
                return False
    if "const" in spec and not _json_equal(value, spec["const"]):
        return False
    if "enum" in spec and not any(_json_equal(value, option) for option in spec["enum"]):
        return False
    if "pattern" in spec:
        if not isinstance(value, str):
            return False
        # The pattern has to cover the whole value, not just a substring.
        if re.fullmatch(spec["pattern"], value) is None:
            return False
    if "minimum" in spec:
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            return False
        if value < spec["minimum"]:
            return False
    return True


def flatten_descriptors(definition):
    """Normalise the input descriptors of a presentation definition."""
    if not isinstance(definition, dict):
        raise _bad("definition", "presentation definition must be an object")
    descriptors = definition.get("input_descriptors")
    if not isinstance(descriptors, list) or not descriptors:
        raise _bad("definition", "input descriptors must be a non empty array")
    seen = set()
    out = []
    for item in descriptors:
        if not isinstance(item, dict):
            raise _bad("definition", "input descriptor must be an object")
        ident = item.get("id")
        if not isinstance(ident, str) or not ident:
            raise _bad("definition", "input descriptor needs an id")
        if ident in seen:
            raise _bad("definition", "input descriptor ids must be unique")
        seen.add(ident)
        constraints = item.get("constraints")
        fields = constraints.get("fields") if isinstance(constraints, dict) else None
        if not isinstance(fields, list) or not fields:
            raise _bad("definition", "input descriptor needs constraint fields")
        normalised = []
        for field in fields:
            if not isinstance(field, dict):
                raise _bad("definition", "constraint field must be an object")
            paths = field.get("path")
            if not isinstance(paths, list) or len(paths) != 1:
                raise _bad("definition", "constraint field needs exactly one path")
            if not isinstance(paths[0], str) or not paths[0]:
                raise _bad("definition", "constraint path must be text")
            spec = field.get("filter")
            _check_filter_spec(spec)
            normalised.append({"path": paths[0], "filter": spec})
        out.append(
            {
                "id": ident,
                "format": item.get("format", _FORMAT),
                "fields": normalised,
            }
        )
    return out


def parse_request(request):
    """Normalise a signed request object or a plain claim mapping."""
    if isinstance(request, dict):
        return _normalise_request({}, request)
    segments = _text(request, "request").split(".")
    if len(segments) != 3:
        raise _bad("request", "request object must be a compact jwt")
    header = _json_object(b64url_decode(segments[0], "request header"), "request header")
    alg = header.get("alg")
    if not isinstance(alg, str) or not alg or alg == "none":
        raise _bad("request", "request object must be signed")
    if not segments[2]:
        raise _bad("request", "request object must carry a signature")
    claims = _json_object(b64url_decode(segments[1], "request claims"), "request claims")
    return _normalise_request(header, claims)


def _normalise_request(header, claims):
    client_id = claims.get("client_id")
    if not isinstance(client_id, str) or not client_id:
        raise _bad("request", "request must carry a client id")
    nonce = claims.get("nonce")
    if not isinstance(nonce, str) or not nonce:
        raise _bad("request", "request must carry a nonce")
    if claims.get("response_type") != "vp_token":
        raise _bad("request", "response type must be vp_token")
    mode = claims.get("response_mode", "fragment")
    if mode not in _RESPONSE_MODES:
        raise _bad("request", "unsupported response mode")
    descriptors = flatten_descriptors(claims.get("presentation_definition"))
    return {
        "header": header,
        "client_id": client_id,
        "nonce": nonce,
        "response_mode": mode,
        "definition": claims.get("presentation_definition"),
        "descriptors": descriptors,
    }


def match_credential(claims, descriptor):
    """Return whether one credential satisfies every constraint field."""
    if not isinstance(claims, dict) or not isinstance(descriptor, dict):
        raise ValueError("claims and descriptor must be mappings")
    fields = descriptor.get("fields")
    if not isinstance(fields, list) or not fields:
        raise _bad("definition", "descriptor has no constraint fields")
    for field in fields:
        try:
            value = _read_path(claims, field["path"])
            passed = _check_filter(value, field.get("filter"))
        except (ValueError, KeyError):
            return False
        if not passed:
            return False
    return True


def _read_credential(jwt):
    if not isinstance(jwt, str):
        raise _bad("credential", "credential must be a compact jwt")
    segments = jwt.split(".")
    if len(segments) != 3:
        raise _bad("credential", "credential must have three segments")
    header = _json_object(b64url_decode(segments[0], "credential header"), "credential header")
    alg = header.get("alg")
    if not isinstance(alg, str) or not alg or alg == "none":
        raise _bad("credential", "credential must be signed")
    if not segments[2]:
        raise _bad("credential", "credential must carry a signature")
    return _json_object(b64url_decode(segments[1], "credential payload"), "credential payload")


def check_submission(submission, descriptors, tokens, definition_id=None):
    """Validate the presentation submission and return its resolved mapping."""
    if not isinstance(submission, dict):
        raise _bad("submission", "presentation submission must be an object")
    mapping = submission.get("descriptor_map")
    if not isinstance(mapping, list) or not mapping:
        raise _bad("submission", "descriptor map must be a non empty array")
    if definition_id is not None and submission.get("definition_id") != definition_id:
        raise _bad("submission", "submission must name its definition")
    known = {item["id"] for item in descriptors}
    seen = set()
    used = []
    out = []
    for entry in mapping:
        if not isinstance(entry, dict):
            raise _bad("submission", "descriptor map entry must be an object")
        ident = entry.get("id")
        if ident not in known:
            raise _bad("submission", "descriptor map names an unknown descriptor")
        if ident in seen:
            raise _bad("submission", "descriptor mapped more than once")
        seen.add(ident)
        if entry.get("format") != _FORMAT:
            raise _bad("submission", "descriptor map uses an unsupported format")
        path = entry.get("path")
        match = _PATH.match(path) if isinstance(path, str) else None
        if match is None:
            raise _bad("submission", "path must address a credential")
        index = int(match.group(1))
        group = tokens.get(ident)
        if not isinstance(group, list) or not group:
            raise _bad("submission", "path addresses a missing credential group")
        if index >= len(group):
            raise _bad("submission", "path index is out of range")
        token = group[index]
        if token in used:
            raise _bad("submission", "a credential cannot satisfy two descriptors")
        used.append(token)
        out.append({"id": ident, "format": _FORMAT, "path": path, "index": index})
    if seen != known:
        raise _bad("submission", "every descriptor must be mapped")
    return out


def build_submission(definition, tokens):
    """Build the submission that maps every descriptor to its first credential."""
    if not isinstance(definition, dict):
        raise _bad("definition", "presentation definition must be an object")
    descriptors = flatten_descriptors(definition)
    if not isinstance(tokens, dict):
        raise ValueError("tokens must map descriptor ids to credential arrays")
    mapping = []
    for descriptor in descriptors:
        ident = descriptor["id"]
        group = tokens.get(ident)
        if not isinstance(group, list) or not group:
            raise ValueError(f"missing credential for descriptor {ident}")
        mapping.append({"id": ident, "format": _FORMAT, "path": "$.verifiableCredential[0]"})
    submission = {"descriptor_map": mapping}
    if definition.get("id") is not None:
        submission["definition_id"] = definition["id"]
    return submission


def _fail(stage, reason):
    return {"ok": False, "reason": reason, "stage": stage, "credentials": None}


def verify_response(response, policy):
    """Run the ordered response pipeline and report the first failure."""
    if not isinstance(response, dict) or not isinstance(policy, dict):
        raise ValueError("response and policy must be mappings")
    try:
        descriptors = flatten_descriptors(policy.get("presentation_definition"))
    except ValueError as exc:
        return _fail("definition", getattr(exc, "reason", "definition"))
    vp_token = response.get("vp_token")
    if not isinstance(vp_token, dict) or not vp_token:
        return _fail("shape", "malformed")
    try:
        mapped = check_submission(
            response.get("presentation_submission"),
            descriptors,
            vp_token,
            policy.get("definition_id"),
        )
    except ValueError as exc:
        return _fail("submission", getattr(exc, "reason", "submission"))
    by_id = {item["id"]: item for item in descriptors}
    parsed = []
    for item in mapped:
        group = vp_token.get(item["id"])
        try:
            claims = _read_credential(group[item["index"]])
        except ValueError as exc:
            return _fail("credential", getattr(exc, "reason", "malformed"))
        parsed.append((item, claims))
    for item, claims in parsed:
        try:
            satisfied = match_credential(claims, by_id[item["id"]])
        except ValueError:
            satisfied = False
        if not satisfied:
            return _fail("descriptor", "unsatisfied")
    nonce = policy.get("nonce")
    audience = policy.get("aud")
    resolved = {}
    for item, claims in parsed:
        if claims.get("nonce") != nonce:
            return _fail("binding", "nonce")
        if claims.get("aud") != audience:
            return _fail("binding", "aud")
        resolved[item["id"]] = claims
    return {"ok": True, "reason": None, "stage": "emit", "credentials": resolved}