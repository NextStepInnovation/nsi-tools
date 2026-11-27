from pathlib import Path
import gzip
import bz2
import json
import functools

import requests
import jmespath
from pymaybe import Nothing

from .common import curry, is_none, new_log, pipe, to_bytes, to_str
from .filesystem import ensure_paths, ensure_paths_curry, slurp, slurpb

__all__ = [
    'maybe_json',
    'json_dumps', 'json_dumpb', 'json_dump', 'json_dump_gz', 'json_dump_bz',
    'json_loads', 'json_slurp',
    'jmes', 
]

log = new_log(__name__)

# ----------------------------------------------------------------------
#
# JSON handling functions
#
# ----------------------------------------------------------------------

@curry
def maybe_json(response: requests.Response, *, default=Nothing()):
    """Parses JSON from a ``requests.Response``, returning ``default`` on error.

    Args:
        response: HTTP response object exposing ``.json()``.
        default: Fallback value returned when ``response.json()`` raises
            ``ValueError``. Defaults to ``Nothing()``.

    Returns:
        Parsed JSON value, or ``default`` if decoding fails.

    Examples:
        >>> r = requests.Response()
        >>> r._content = b'{"ok": true}'
        >>> maybe_json(r)
        {'ok': True}
        >>> r._content = b'not-json'
        >>> maybe_json(r, default={})
        {}
    """
    try:
        return response.json()
    except ValueError:
        return default

@curry
@functools.wraps(json.dumps)
def json_dumps(obj, **kw):
    """Serializes ``obj`` to a JSON ``str`` with ``default=str`` fallback.

    Curried wrapper around ``json.dumps`` that defaults ``default=str`` if not
    explicitly supplied in ``kw``.

    Args:
        obj: Python object to serialize.
        **kw: Additional keyword arguments forwarded to ``json.dumps``.

    Returns:
        JSON-formatted string.

    Examples:
        >>> json_dumps({'a': Path('x')})
        '{"a": "x"}'
    """
    if 'default' not in kw:
        kw['default'] = str
    return json.dumps(obj, **kw)

@curry
@functools.wraps(json.dumps)
def json_dumpb(obj, **kw):
    """Serializes ``obj`` to UTF-8 JSON ``bytes`` via ``json_dumps`` (curried).

    Args:
        obj: Python object to serialize.
        **kw: Additional keyword arguments forwarded to ``json_dumps``.

    Returns:
        JSON-formatted ``bytes``.

    Examples:
        >>> json_dumpb({'a': 1})
        b'{"a": 1}'
    """
    return pipe(
        json_dumps(obj, **kw),
        to_bytes,
    )

@curry
@functools.wraps(json.loads)
def json_loads(*a, **kw):
    """Parses a JSON string or bytes payload (curried ``json.loads``).

    Args:
        *a: Positional arguments forwarded to ``json.loads``.
        **kw: Keyword arguments forwarded to ``json.loads``.

    Returns:
        Deserialized Python object.

    Examples:
        >>> pipe('{"a": 1}', json_loads)
        {'a': 1}
    """
    return json.loads(*a, **kw)

@ensure_paths
def json_slurp(path: Path):
    """Loads and parses JSON from ``path`` (supporting ``.gz`` and ``.bz2``).

    Automatically decompresses files ending in ``.gz``, ``.bz2``, or ``.bz``
    before decoding with ``json_loads``.

    Args:
        path: File path to read and deserialize.

    Returns:
        Deserialized Python object from the JSON file.

    Examples:
        >>> import tempfile
        >>> with tempfile.TemporaryDirectory() as temp:
        ...     p = Path(temp) / 'data.json'
        ...     _ = p.write_text('{"k": 1}')
        ...     json_slurp(p)
        {'k': 1}
    """
    decomp = {
        '.gz': gzip.decompress,
        '.bz2': bz2.decompress,
        '.bz': bz2.decompress,
    }
    if path.suffix in decomp:
        data = pipe(
            path,
            slurpb,
            decomp[path.suffix],
            to_str,
        )
    else:
        data = slurp(path)
    return json_loads(data)

@ensure_paths_curry
def json_dump(path: Path, obj, gz: bool=False, bz: bool=False, **kw):
    """Serializes ``obj`` as JSON and writes it to ``path`` (curried).

    Optionally compresses output using gzip (``gz=True``) or bzip2
    (``bz=True``). Pre-configured aliases ``json_dump_gz`` and
    ``json_dump_bz`` are also exported.

    Args:
        path: Destination file path.
        obj: Python object to serialize as JSON.
        gz: Whether to gzip-compress the JSON bytes. Defaults to ``False``.
        bz: Whether to bzip2-compress the JSON bytes (used when ``gz`` is
            ``False`` and ``bz`` is ``True``). Defaults to ``False``.
        **kw: Additional keyword arguments forwarded to ``json_dumps`` or
            ``json_dumpb``.

    Returns:
        Number of bytes or characters written to ``path``.

    Examples:
        >>> import tempfile
        >>> with tempfile.TemporaryDirectory() as temp:
        ...     p = Path(temp) / 'out.json.gz'
        ...     _ = json_dump_gz(p, {'a': 1})
        ...     json_slurp(p)
        {'a': 1}
    """
    data = pipe(
        json_dumpb(obj, **kw),
        gzip.compress if gz else bz2.compress,
    ) if gz or bz else json_dumps(obj, **kw)
    writer = path.write_bytes if gz or bz else path.write_text
    return writer(data)
json_dump_gz = json_dump(gz=True)
json_dump_bz = json_dump(bz=True)



@curry
def jmes(search, d, *, default=Nothing()):
    """Evaluates a JMESPath query against ``d`` (curried).

    If ``is_none(d)`` is ``True``, logs an error and returns ``default``.

    Args:
        search: JMESPath query expression string.
        d: Input JSON-like mapping or sequence to query.
        default: Fallback value returned when ``is_none(d)`` is ``True``.
            Defaults to ``Nothing()``.

    Returns:
        Result of ``jmespath.search(search, d)``, or ``default`` when ``d`` is
        ``None``/``Nothing``.

    Examples:
        >>> pipe({'a': {'b': [10, 9, 8]}}, jmes('a.b[2]'))
        8
    """
    if is_none(d):
        log.error(
            f'null dict passed to jmes (search: {search})'
        )
        return default
    return jmespath.search(search, d)


