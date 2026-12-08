from __future__ import annotations

import json
import ssl
import urllib.error
import urllib.parse
import urllib.request
from typing import Optional

from .models import Endpoint, ResponseSnapshot, Role

DEFAULT_UA = "authz-diff/0.1 (+https://github.com/astrakp/authz-diff)"


def send(
    base_url: str,
    endpoint: Endpoint,
    role: Role,
    timeout: float = 10.0,
    verify_tls: bool = True,
    extra_headers: Optional[dict[str, str]] = None,
) -> ResponseSnapshot:
    url = base_url.rstrip("/") + "/" + endpoint.resolved_path().lstrip("/")
    if endpoint.query:
        sep = "&" if "?" in url else "?"
        url = url + sep + urllib.parse.urlencode(endpoint.query)

    data = None
    headers = {"User-Agent": DEFAULT_UA, "Accept": "application/json, */*"}
    if role.token:
        headers["Authorization"] = f"Bearer {role.token}"
    headers.update(role.headers or {})
    if extra_headers:
        headers.update(extra_headers)
    if role.cookies:
        headers["Cookie"] = role.cookies

    if endpoint.body is not None:
        if isinstance(endpoint.body, (dict, list)):
            data = json.dumps(endpoint.body).encode()
            headers.setdefault("Content-Type", "application/json")
        elif isinstance(endpoint.body, str):
            data = endpoint.body.encode()
        else:
            data = str(endpoint.body).encode()

    req = urllib.request.Request(url, data=data, headers=headers, method=endpoint.method.upper())
    ctx = None
    if not verify_tls:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            body = resp.read() or b""
            ct = resp.headers.get("Content-Type", "")
            preview = body[:500].decode("utf-8", errors="replace")
            return ResponseSnapshot(
                status=resp.status,
                length=len(body),
                content_type=ct,
                body_preview=preview,
                headers=dict(resp.headers),
            )
    except urllib.error.HTTPError as e:
        body = b""
        try:
            body = e.read() or b""
        except Exception:
            pass
        ct = e.headers.get("Content-Type", "") if e.headers else ""
        preview = body[:500].decode("utf-8", errors="replace")
        return ResponseSnapshot(
            status=e.code,
            length=len(body),
            content_type=ct,
            body_preview=preview,
            headers=dict(e.headers) if e.headers else {},
        )
    except Exception as e:
        return ResponseSnapshot(
            status=0,
            length=0,
            content_type="",
            body_preview="",
            headers={},
            error=f"{type(e).__name__}: {e}",
        )
