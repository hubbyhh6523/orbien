#!/usr/bin/env python3
"""Check `doc/openapi.yaml` against the real dashboard routes (#3, slice 3).

Fails when:
  1. a route in `server/src/dashboard/routes.rs` is missing from the
     spec, or the spec lists a route that does not exist;
  2. an operation's 200 JSON response has no schema;
  3. an embedded sample response (`example`) does not validate against
     its schema.

Usage: python3 scripts/check-openapi.py
Requires: pyyaml, jsonschema (pip install pyyaml jsonschema).
"""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ROUTES_RS = ROOT / "server/src/dashboard/routes.rs"
SPEC = ROOT / "doc/openapi.yaml"

try:
    import yaml
except ImportError:
    print("check-openapi: PyYAML is required (pip install pyyaml)")
    sys.exit(2)

try:
    import jsonschema
except ImportError:
    print("check-openapi: jsonschema is required (pip install jsonschema)")
    sys.exit(2)

METHODS = {"get", "post", "put", "delete", "patch", "head", "options"}

# Routes that are real HTTP surface but intentionally outside the spec:
# the SPA entry points and static assets (the spec covers the API plus
# /healthz and /metrics).
EXCLUDED_PREFIXES = ("/static", "/favicon.ico")
EXCLUDED_EXACT = {"/"}
WILDCARD = "{*path}"


def extract_routes(source: str) -> set[tuple[str, str]]:
    """Parse `.route("path", method(...))` calls out of routes.rs.

    Handles multi-line calls and chained methods, e.g.
    `.route("/api/v1/clients/{id}", get(get_client).delete(delete_client))`.
    """
    routes: set[tuple[str, str]] = set()
    pos = 0
    while True:
        start = source.find(".route(", pos)
        if start < 0:
            break
        # Find the matching close paren by counting.
        i = source.index("(", start)
        depth = 0
        j = i
        while j < len(source):
            if source[j] == "(":
                depth += 1
            elif source[j] == ")":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        call = source[i + 1 : j]
        pos = j + 1
        m = re.match(r'\s*"([^"]+)"\s*,(.*)$', call, re.S)
        if not m:
            continue
        path, rest = m.group(1), m.group(2)
        if WILDCARD in path or path in EXCLUDED_EXACT:
            continue
        if path.startswith(EXCLUDED_PREFIXES):
            continue
        for method in re.findall(r"\b(get|post|put|delete|patch|head|options)\s*\(", rest):
            if method == "any":
                continue
            routes.add((method, path))
        # `axum::routing::any(...)` (the /api/* JSON-404 fallback) is not
        # a real endpoint and is covered by the exclusion above via the
        # wildcard path; nothing else to do.
    return routes


def spec_routes(spec: dict) -> set[tuple[str, str]]:
    routes: set[tuple[str, str]] = set()
    for path, ops in (spec.get("paths") or {}).items():
        for method in ops:
            if method in METHODS:
                routes.add((method, path))
    return routes


def resolve_refs(node, root):
    """Inline local `$ref`s (`#/components/...`) so the schema can be
    validated without a ref-resolving library. Sibling keys next to a
    `$ref` win over the referenced schema."""
    if isinstance(node, dict):
        if "$ref" in node:
            ref = node["$ref"]
            if not ref.startswith("#/"):
                raise ValueError(f"check-openapi: external $ref not supported: {ref}")
            target = root
            for part in ref[2:].split("/"):
                target = target[part]
            merged = resolve_refs(target, root)
            for key, value in node.items():
                if key != "$ref":
                    merged[key] = resolve_refs(value, root)
            return merged
        return {key: resolve_refs(value, root) for key, value in node.items()}
    if isinstance(node, list):
        return [resolve_refs(value, root) for value in node]
    return node


def check_examples(spec: dict) -> list[str]:
    """Validate every embedded 200-response example against its schema."""
    errors: list[str] = []
    for path, ops in (spec.get("paths") or {}).items():
        for method, op in ops.items():
            if method not in METHODS:
                continue
            responses = op.get("responses") or {}
            ok = responses.get("200") or responses.get(200)
            if not ok:
                continue
            content = ok.get("content") or {}
            media = content.get("application/json")
            if not media:
                continue
            schema = media.get("schema")
            if schema is None:
                errors.append(f"{method.upper()} {path}: 200 response has no schema")
                continue
            example = media.get("example")
            if example is None:
                continue
            # OpenAPI 3.0 `nullable` is not a JSON Schema keyword; the
            # validator ignores it, which is fine — the schemas that
            # matter (required fields, types) are still enforced.
            validator = jsonschema.Draft202012Validator(resolve_refs(schema, spec))
            for err in validator.iter_errors(example):
                errors.append(
                    f"{method.upper()} {path}: sample response fails schema: "
                    f"{err.message} (at {'/'.join(map(str, err.path)) or '<root>'})"
                )
    return errors


def main() -> int:
    source = ROUTES_RS.read_text()
    spec = yaml.safe_load(SPEC.read_text())
    if not isinstance(spec, dict) or "paths" not in spec:
        print(f"check-openapi: {SPEC} is not a valid OpenAPI document")
        return 1

    real = extract_routes(source)
    # The spec covers the API surface plus /healthz and /metrics; the
    # SPA/static routes are excluded by the extractor above.
    documented = spec_routes(spec)

    errors: list[str] = []
    for method, path in sorted(real - documented):
        errors.append(f"route missing from spec: {method.upper()} {path}")
    for method, path in sorted(documented - real):
        errors.append(f"spec lists a route that does not exist: {method.upper()} {path}")
    errors.extend(check_examples(spec))

    if errors:
        print(f"check-openapi: {len(errors)} problem(s) in {SPEC}:")
        for e in errors:
            print(f"  - {e}")
        return 1
    print(
        f"check-openapi: OK ({len(real)} routes, "
        f"{len(documented)} documented, samples validated)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
