from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .models import Endpoint

HTTP_METHODS = {"get", "post", "put", "patch", "delete", "head", "options"}


def load_endpoints(path: str) -> list[Endpoint]:
    p = Path(path)
    data = json.loads(p.read_text())
    # Heuristic: OpenAPI spec has "paths"; simple list has "endpoints" or is a list.
    if isinstance(data, list):
        return [_endpoint_from_dict(d) for d in data]
    if "paths" in data:
        return _from_openapi(data)
    if "endpoints" in data:
        return [_endpoint_from_dict(d) for d in data["endpoints"]]
    raise ValueError(
        "Unrecognized spec format: expected OpenAPI 'paths', an 'endpoints' list, or a JSON list"
    )


def _endpoint_from_dict(d: dict[str, Any]) -> Endpoint:
    return Endpoint(
        method=d["method"].upper(),
        path=d["path"],
        name=d.get("name", ""),
        body=d.get("body"),
        query=d.get("query") or {},
        path_params=d.get("path_params") or {},
        path_params_by_role=d.get("path_params_by_role") or d.get("vars_by_role") or {},
        public=bool(d.get("public", False)),
        owner_role=d.get("owner_role", ""),
    )


def _from_openapi(spec: dict[str, Any]) -> list[Endpoint]:
    endpoints: list[Endpoint] = []
    for path, item in (spec.get("paths") or {}).items():
        if not isinstance(item, dict):
            continue
        common_params = item.get("parameters") or []
        for method, op in item.items():
            if method.lower() not in HTTP_METHODS:
                continue
            if not isinstance(op, dict):
                continue
            name = op.get("operationId") or op.get("summary") or ""
            params = common_params + (op.get("parameters") or [])
            path_params = _synth_path_params(params)
            body = _synth_body(op)
            query = _synth_query(params)
            x = op.get("x-authz-diff") or {}
            endpoints.append(
                Endpoint(
                    method=method.upper(),
                    path=path,
                    name=name,
                    body=body,
                    query=query,
                    path_params=path_params,
                    path_params_by_role=x.get("path_params_by_role") or {},
                    public=bool(x.get("public", False)),
                    owner_role=x.get("owner_role", ""),
                )
            )
    return endpoints


def _synth_path_params(params: list[dict[str, Any]]) -> dict[str, str]:
    out: dict[str, str] = {}
    for p in params:
        if not isinstance(p, dict) or p.get("in") != "path":
            continue
        name = p.get("name")
        if not name:
            continue
        schema = (p.get("schema") or {})
        if "example" in p:
            out[name] = str(p["example"])
        elif "example" in schema:
            out[name] = str(schema["example"])
        elif schema.get("type") == "integer":
            out[name] = "1"
        else:
            out[name] = "1"
    return out


def _synth_query(params: list[dict[str, Any]]) -> dict[str, str]:
    out: dict[str, str] = {}
    for p in params:
        if not isinstance(p, dict) or p.get("in") != "query":
            continue
        if not p.get("required"):
            continue
        name = p.get("name")
        if not name:
            continue
        schema = (p.get("schema") or {})
        if "example" in p:
            out[name] = str(p["example"])
        elif "default" in schema:
            out[name] = str(schema["default"])
        elif schema.get("type") == "integer":
            out[name] = "1"
        else:
            out[name] = "test"
    return out


def _synth_body(op: dict[str, Any]) -> Any:
    rb = op.get("requestBody") or {}
    content = rb.get("content") or {}
    # prefer json
    for ct in ("application/json", "application/*+json"):
        if ct in content:
            schema = (content[ct] or {}).get("schema") or {}
            example = (content[ct] or {}).get("example")
            if example is not None:
                return example
            return _example_from_schema(schema)
    # any json-ish content
    for ct, v in content.items():
        if "json" in ct:
            example = (v or {}).get("example")
            if example is not None:
                return example
            return _example_from_schema((v or {}).get("schema") or {})
    return None


def _example_from_schema(schema: dict[str, Any]) -> Any:
    if not schema:
        return None
    if "example" in schema:
        return schema["example"]
    if "default" in schema:
        return schema["default"]
    t = schema.get("type")
    if t == "object":
        props = schema.get("properties") or {}
        required = set(schema.get("required") or [])
        obj = {}
        for k, v in props.items():
            if k in required or "example" in (v or {}) or "default" in (v or {}):
                obj[k] = _example_from_schema(v or {})
        return obj or None
    if t == "array":
        item = _example_from_schema(schema.get("items") or {})
        return [item] if item is not None else []
    if t == "integer":
        return 1
    if t == "number":
        return 1.0
    if t == "boolean":
        return False
    if t == "string":
        if "enum" in schema and schema["enum"]:
            return schema["enum"][0]
        fmt = schema.get("format")
        if fmt == "uuid":
            return "00000000-0000-0000-0000-000000000001"
        if fmt in ("date-time", "date"):
            return "2025-01-01T00:00:00Z"
        return "test"
    return None
