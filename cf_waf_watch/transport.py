"""One JSON POST over HTTPS that never follows a redirect."""

import http.client
import json
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping
from dataclasses import dataclass

from . import __version__

MAX_BODY = 16 * 1024 * 1024  # decoded text can take four times as much, and the container has 256 MiB


class TransportError(Exception):
    """DNS, TLS, timeout or a broken connection. The message holds no URL."""


class ResponseTooLarge(TransportError):
    pass


@dataclass(frozen=True)
class Response:
    status: int
    headers: Mapping[str, str]  # keys lower-cased
    body: bytes


Post = Callable[[str, Mapping[str, str], object, float], Response]  # url, headers, payload, timeout


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """The default handler would copy the Authorization header to the new host.

    Overriding redirect_request is not enough: a malformed Location raises ValueError before it is called.
    """

    def http_error_302(self, *args):
        return None

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302


_opener = urllib.request.build_opener(_NoRedirect)


def _open(request: urllib.request.Request, timeout: float):
    try:
        return _opener.open(request, timeout=timeout)
    except urllib.error.HTTPError as error:
        return error  # it is a response as well


def post_json(url: str, headers: Mapping[str, str], payload: object, timeout: float) -> Response:
    request = urllib.request.Request(
        url,
        data=json.dumps(payload).encode(),
        headers={**headers, "Content-Type": "application/json", "User-Agent": f"cf-waf-watch/{__version__}"},
        method="POST",
    )
    try:
        with _open(request, timeout) as reply:
            body = reply.read(MAX_BODY + 1)
            response = Response(reply.status, {k.lower(): v for k, v in reply.headers.items()}, body)
    except (OSError, http.client.HTTPException, UnicodeError) as error:
        cause = getattr(error, "reason", None)
        name = type(cause if isinstance(cause, Exception) else error).__name__
        raise TransportError(f"connection failed ({name})") from None
    if len(body) > MAX_BODY:
        raise ResponseTooLarge(f"response larger than {MAX_BODY} bytes")
    # read(n) returns quietly when the connection breaks early, so compare with the announced length.
    length = response.headers.get("content-length", "")
    if length.isdecimal() and len(body) < int(length):
        raise TransportError("connection failed (IncompleteRead)")
    return response
