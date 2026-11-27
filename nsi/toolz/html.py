import logging

import bs4
import requests

__all__ = [
    # html
    'soup', 'soup_from_url',
]

from .common import pipe, curry
from .text_processing import clip_text

# ----------------------------------------------------------------------
#
# HTML handling functions
#
# ----------------------------------------------------------------------

@curry
def soup(content: str, **kw):
    """Parses HTML/XML ``content`` into a ``BeautifulSoup`` object (curried).

    Defaults ``features='lxml'`` when ``features`` is not specified in ``kw``.

    Args:
        content: Markup string or bytes to parse.
        **kw: Additional keyword arguments forwarded to ``bs4.BeautifulSoup``.

    Returns:
        A ``bs4.BeautifulSoup`` document tree.

    Examples:
        >>> doc = pipe('<html><body><h1>Hi</h1></body></html>', soup)
        >>> doc.h1.text
        'Hi'
    """
    if 'features' not in kw:
        kw['features'] = 'lxml'
    return bs4.BeautifulSoup(content, **kw)

@curry
def soup_from_url(url: str, soup_kw: dict = None, **requests_kw):
    """Fetches ``url`` via ``requests.get`` and parses HTTP 200 content as soup.

    Logs an error on non-200 status codes or exceptions and returns ``None``
    unless ``KeyboardInterrupt`` is raised.

    Args:
        url: Target HTTP/HTTPS URL to fetch.
        soup_kw: Optional dictionary of keyword arguments forwarded to
            ``soup``. Defaults to ``None``.
        **requests_kw: Additional keyword arguments forwarded to
            ``requests.get``.

    Returns:
        A ``bs4.BeautifulSoup`` object when status code is 200, otherwise
        ``None``.

    Examples:
        >>> doc = soup_from_url('https://example.com')  # doctest: +SKIP
        >>> doc.title.text  # doctest: +SKIP
        'Example Domain'
    """
    try:
        match requests.get(url, **requests_kw):
            case requests.Response(status_code=200) as r_200:
                return pipe(
                    r_200.content,
                    soup(**(soup_kw or {})),
                )
            case error:
                content = clip_text(100, error.text)
                logging.error(
                    f'Got a response with code: {error.status_code} and'
                    f' content: {content}'
                )
    except KeyboardInterrupt:
        raise
    except:
        logging.exception(
            f'--EXCEPTION-- Problem loading URL {url} with kwargs: {requests_kw}'
        )
