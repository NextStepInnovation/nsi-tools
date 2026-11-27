import urllib
from typing import Tuple

import requests
from pymaybe import Nothing

from .common import pipe, map

__all__ = [
    # http
    'session_with_cookies', 'url', 'valid_content', 'valid_response',
]

# ----------------------------------------------------------------------
#
# HTTP functions
#
# ----------------------------------------------------------------------

def url(*parts):
    """Joins a base URL with path segments using ``urllib.parse.urljoin``.

    Converts all arguments to ``str``, joins the trailing segments with
    ``'/'``, and resolves them against the first argument.

    Args:
        *parts: Base URL followed by zero or more path segments.

    Returns:
        The joined URL string.

    Examples:
        >>> url('https://example.com/', 'api', 'v1', 'users')
        'https://example.com/api/v1/users'
    """
    base, *path = pipe(parts, map(str))
    return urllib.parse.urljoin(
        base, '/'.join(path),
        # base, Path(*path).as_posix(),
    )

def session_with_cookies(cookies: Tuple[dict]=None):
    """Creates a ``requests.Session`` populated with cookie dictionaries.

    Args:
        cookies: Sequence of keyword-argument dictionaries passed to
            ``requests.cookies.create_cookie``. Defaults to ``None``.

    Returns:
        A configured ``requests.Session`` instance.

    Examples:
        >>> s = session_with_cookies(({'name': 'sid', 'value': '123'},))
        >>> s.cookies.get('sid')
        '123'
    """
    cookies = cookies or [{}]
    session = requests.Session()
    for cookie_dict in cookies:
        session.cookies.set_cookie(
            requests.cookies.create_cookie(**cookie_dict)
        )
    return session

def valid_response(response: requests.Response):
    """Checks whether ``response.status_code`` is in the 2xx success range.

    Args:
        response: A ``requests.Response`` object.

    Returns:
        ``True`` if ``200 <= response.status_code < 300``, otherwise
        ``False``.

    Examples:
        >>> r = requests.Response()
        >>> r.status_code = 200
        >>> valid_response(r)
        True
        >>> r.status_code = 404
        >>> valid_response(r)
        False
    """
    return response.status_code in range(200, 300)

def valid_content(response: requests.Response):
    """Returns ``response.content`` for 2xx responses, or ``Nothing()``.

    Args:
        response: A ``requests.Response`` object.

    Returns:
        ``response.content`` if ``valid_response(response)`` is ``True``,
        otherwise ``Nothing()``.

    Examples:
        >>> r = requests.Response()
        >>> r.status_code = 200
        >>> r._content = b'ok'
        >>> valid_content(r)
        b'ok'
        >>> r.status_code = 500
        >>> valid_content(r)
        None
    """
    return response.content if valid_response(response) else Nothing()
    