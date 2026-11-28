"""Central browser boundary: Host, Origin, Fetch-Metadata, Content-Type, CSRF.

Since Alpha 87 these checks apply to every HTTP route through
``TriageHandler._guard`` (see ``web.py``) together with the session check in
``web_auth``. They are not authentication by themselves.

* Host: IP literals, ``localhost``, the system hostname, ``<hostname>.local``
  and names in ``FORENSIC_TRIAGE_ALLOWED_HOSTS``. Anything else (for example a
  DNS-rebinding name) is refused before any route logic runs.
* Origin: if a browser sends one, it must equal ``scheme://Host`` exactly.
* ``Sec-Fetch-Site`` ``cross-site``/``same-site`` is refused.
* Forwarding headers (``X-Forwarded-*``) are never used for these decisions.
* Mutations need the session-bound ``X-Triage-CSRF`` header and the
  route's declared Content-Type (JSON, or ``application/octet-stream`` for the
  signed offline update).
"""
from __future__ import annotations

import ipaddress
import os
import secrets
import socket
from urllib.parse import urlsplit

JSON = "application/json"
OCTET_STREAM = "application/octet-stream"


def hostname_authorized(host: str) -> bool:
    host = host.lower().rstrip('.')
    if not host:
        return False
    try:
        ipaddress.ip_address(host)
        return True  # IP literals cannot be DNS-rebound to a different host.
    except ValueError:
        name = socket.gethostname().lower().rstrip('.')
        allowed = {'localhost', name, name.split('.')[0] + '.local'}
        allowed.update(x.strip().lower().rstrip('.') for x in os.environ.get('FORENSIC_TRIAGE_ALLOWED_HOSTS', '').split(',') if x.strip())
        return host in allowed


def validate_host_and_origin(headers) -> None:
    """Refuse foreign Host names, foreign Origins and cross-site fetches."""
    host = headers.get('Host', '')
    if len(host) > 255 or host.strip() != host or any(c in host for c in '/\\,@#?\r\n'):
        raise ValueError('Nicht freigegebener Host.')
    try:
        parsed = urlsplit('http://' + host)
        _ = parsed.port
        if not hostname_authorized(parsed.hostname or '') or parsed.username or parsed.password:
            raise ValueError()
    except ValueError as exc:
        raise ValueError('Nicht freigegebener Host.') from exc
    origin = headers.get('Origin')
    if origin is not None:
        try:
            source = urlsplit(origin)
            if source.scheme not in ('http', 'https') or source.netloc.lower() != host.lower() or source.path or source.query or source.fragment:
                raise ValueError()
        except ValueError as exc:
            raise ValueError('Fremder oder ungültiger Browser-Origin.') from exc
    if headers.get('Sec-Fetch-Site', '') in ('cross-site', 'same-site'):
        raise ValueError('Browserzugriff muss same-origin sein.')


def content_type(headers) -> str:
    return headers.get('Content-Type', '').split(';', 1)[0].strip().lower()


def validate_content_type(headers, expected: str) -> None:
    if content_type(headers) != expected:
        raise ValueError(f'Anfrage benötigt Content-Type {expected}.')


def validate_csrf(headers, token: str) -> None:
    supplied = headers.get('X-Triage-CSRF', '')
    if not token or not supplied or not supplied.isascii() or not secrets.compare_digest(supplied, token):
        raise ValueError('Sicherheitsbestätigung (CSRF) fehlt oder ist abgelaufen. Ansicht neu laden.')


def validate_request(headers, token: str, *, mutation=False, expected_type: str = JSON):
    """Compatibility wrapper used since Alpha 86 (token is now session-bound)."""
    validate_host_and_origin(headers)
    if mutation:
        validate_content_type(headers, expected_type)
        validate_csrf(headers, token)
