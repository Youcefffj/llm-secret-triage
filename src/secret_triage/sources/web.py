"""A JSON API over HTTPS, with one account: what Confluence and Bitbucket sources talk to.

TLS is always checked: a company authority goes in SSL_CERT_FILE. A proxy comes
from HTTPS_PROXY, as urllib does. With an account name, the token is sent as
Basic (Cloud services: an email or user and an API token); without, as Bearer
(Data Center: a personal or HTTP access token).
"""

import base64
import json
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

_TIMEOUT = 60


class WebError(OSError):
    """A request that got no usable answer. `reason` is a key the page translates."""

    def __init__(self, reason: str, detail: str):
        super().__init__(f"{reason}: {detail}")
        self.reason = reason
        self.detail = detail


class Api:
    def __init__(self, base_url: str, username: str, token: str | None, *, missing: str):
        """`missing` is the reason a 404 gets: the address is not the service it should be."""
        self.base = base_url.strip().rstrip("/")
        self.missing = missing
        if not self.base.startswith(("https://", "http://")):
            raise WebError(missing, f"not a web address: {base_url!r}")
        if username:
            pair = f"{username}:{token or ''}".encode()
            self.auth = "Basic " + base64.b64encode(pair).decode()
        else:
            self.auth = f"Bearer {token or ''}"

    def url(self, path: str) -> str:
        return path if path.startswith(("https://", "http://")) else self.base + path

    def open(self, path: str, params: dict | None = None):
        """The response to a GET, retried when the service says to slow down."""
        address = self.url(path)
        if params:
            address += ("&" if "?" in address else "?") + urllib.parse.urlencode(params)
        request = urllib.request.Request(
            address, headers={"Authorization": self.auth, "Accept": "application/json"}
        )
        for attempt in range(4):
            try:
                return urllib.request.urlopen(request, timeout=_TIMEOUT)
            except urllib.error.HTTPError as error:
                if error.code in (429, 503) and attempt < 3:
                    time.sleep(min(float(error.headers.get("Retry-After") or 2**attempt), 30))
                    continue
                if error.code in (401, 403):
                    raise WebError("auth", f"HTTP {error.code} on {path}") from error
                if error.code == 404:
                    raise WebError(self.missing, f"HTTP 404 on {address}") from error
                raise WebError("unreachable", f"HTTP {error.code} on {path}") from error
            except urllib.error.URLError as error:
                if isinstance(error.reason, ssl.SSLCertVerificationError):
                    raise WebError("tls", str(error.reason)) from error
                raise WebError("unreachable", str(error.reason)) from error
            except (TimeoutError, OSError) as error:
                raise WebError("unreachable", str(error)) from error
        raise WebError("unreachable", f"still told to slow down on {path}")

    def get(self, path: str, params: dict | None = None) -> dict:
        with self.open(path, params) as response:
            try:
                return json.load(response)
            except ValueError as error:
                raise WebError(self.missing, f"no JSON from {path}") from error
