from pathlib import Path
import hashlib
import base64
import binascii
from collections.abc import Callable as Function
import json
from typing import Union, Callable, Any

from Crypto.Hash import MD4

from .common import (
    curry, is_str, pipe, to_bytes, to_str, compose_left, call,
)
from .json import json_dumps
from .pyrsistent import no_pyrsistent
from .. import logging

log = logging.new_log(__name__)

__all__ = [
    # hashing
    'b64decode', 'b64decode_str', 'b64encode', 'b64encode_str', 'hash_path', 
    'md5', 'sha1', 'sha256', 'sha512', 'nt', 'hash_object',
]

# ----------------------------------------------------------------------
#
# Hashing and encoding functions
#
# ----------------------------------------------------------------------

def b64decode(content: Union[bytes, str]):
    """Base64-decodes ``content`` after padding to a multiple of 4 bytes.

    Also exported as ``b64decode_str`` (which decodes the resulting bytes to
    ``str``).

    Args:
        content: Base64-encoded ``bytes`` or ``str`` input.

    Returns:
        Decoded ``bytes``.

    Examples:
        >>> b64decode('aGVsbG8=')
        b'hello'
        >>> b64decode_str('aGVsbG8')
        'hello'
    """
    return base64.b64decode(
        to_bytes(content) + b'=' * (len(content) % 4)
    )
b64decode_str = compose_left(b64decode, to_str)

def b64encode(content: Union[bytes, str]):
    """Base64-encodes ``content`` to ``bytes``.

    Converts ``content`` via ``to_bytes`` and encodes with
    ``base64.b64encode``. Also exported as ``b64encode_str`` (which returns
    ``str``).

    Args:
        content: Input ``bytes`` or ``str`` to encode.

    Returns:
        Base64-encoded ``bytes``.

    Examples:
        >>> b64encode('hello')
        b'aGVsbG8='
        >>> b64encode_str('hello')
        'aGVsbG8='
    """
    return pipe(
        content,
        to_bytes,
        base64.b64encode,
    )
b64encode_str = compose_left(b64encode, to_str)

@curry
def hash_path(path: Union[str, Path], hash_func=hashlib.sha256):
    """Computes a streaming hex digest for the file at ``path`` (curried).

    Expands ``~`` in ``path`` and reads the file in 4096-byte chunks.

    Args:
        path: File path (``str`` or ``Path``) to hash.
        hash_func: Hash constructor callable returning a ``hashlib``-compatible
            hash object. Defaults to ``hashlib.sha256``.

    Returns:
        Hexadecimal digest string for the file contents.

    Examples:
        >>> import tempfile
        >>> with tempfile.TemporaryDirectory() as temp:
        ...     p = Path(temp) / 'data.bin'
        ...     _ = p.write_bytes(b'abc')
        ...     hash_path(p, hashlib.md5)
        '900150983cd24fb0d6963f7d28e17f72'
    """
    hash_obj = hash_func()
    with Path(path).expanduser().open('rb') as rfp:
        for chunk in iter(lambda: rfp.read(4096), b''):
            hash_obj.update(chunk)
    return hash_obj.hexdigest()

def hash_content(hasher: Callable):
    def do_hash(content: Union[str, bytes]):
        if is_str(content):
            content = content.encode()
        return pipe(
            content,
            hasher,
            lambda h: h.hexdigest(),
        )
    return do_hash

def nt(content: str):
    """Computes the Windows NT (MD4 of UTF-16LE) hex digest of ``content``.

    Args:
        content: Password or text string to hash.

    Returns:
        Lowercase 32-character hexadecimal MD4 digest string.

    Examples:
        >>> nt('password')
        '8846f7eaee8fb117ad06bdd830b7586c'
    """
    md4 = MD4.new()
    md4.update(content.encode('utf-16le'))
    return md4.hexdigest()

md5 = hash_content(hashlib.md5)
sha1 = hash_content(hashlib.sha1)
sha256 = hash_content(hashlib.sha256)
sha512 = hash_content(hashlib.sha512)

@curry
def hash_object(obj: Any, hash_func=sha256):
    """Computes a deterministic hash digest for an arbitrary Python object.

    Normalizes ``obj`` with ``no_pyrsistent`` and serializes it with
    ``json_dumps(sort_keys=True)`` before calling ``hash_func``. If JSON
    serialization fails, falls back to ``str(no_pyrsistent(obj))``.

    Args:
        obj: Arbitrary object to hash.
        hash_func: Hash function accepting a string or bytes and returning a
            digest string. Defaults to ``sha256``.

    Returns:
        Digest string returned by ``hash_func``.

    Examples:
        >>> hash_object({'b': 2, 'a': 1}) == hash_object({'a': 1, 'b': 2})
        True
        >>> len(hash_object([1, 2, 3], md5))
        32
    """
    try:
        return pipe(
            obj,
            no_pyrsistent,
            json_dumps(sort_keys=True),
            hash_func,
        )
    except:
        log.exception(f'Problem hashing {obj}')
    return pipe(
        obj,
        no_pyrsistent,
        str,
        hash_func,
    )

