# -*- coding: utf-8 -*-
from pathlib import Path
import io
import gzip
import string
import typing as T

import chardet
import charset_normalizer

from .common import (
    pipe, map, filter, curry,
)
from .filesystem import ensure_paths
from .. import logging

__all__ = [
    # binary_data
    'is_binary_string', 'is_binary', 'strings', 'detect_encoding',
]

log = logging.new_log(__name__)


_control_chars = b'\n\r\t\f\b'
_printable_ascii = _control_chars + bytes(range(32, 127))
_printable_high_ascii = bytes(range(127, 256))

NULL_RATIO = 0.01

def get_starting_chunk(filename, length=1024):
    """
    :param filename: File to open and get the first little chunk of.
    :param length: Number of bytes to read, default 1024.
    :returns: Starting chunk of bytes.
    """
    # Ensure we open the file in binary mode
    try:
        with open(filename, 'rb') as f:
            chunk = f.read(length)
            return chunk
    except IOError as e:
        print(e)

def is_gzip(content: bytes):
    result = True
    with gzip.open(io.BytesIO(content)) as gzfp:
        try:
            gzfp.read()
        except gzip.BadGzipFile:
            result = False
        except:
            pass
    return result

@curry
def strings(path: T.Union[Path, bytes], min=4):
    """Yields printable ASCII-like substrings of length >= ``min`` from a file.

    Reads ``path`` in text mode (ignoring decoding errors) and yields maximal
    contiguous runs of characters in ``string.printable`` having length at
    least ``min``.

    Args:
        path: File path (``str`` or ``Path``) to scan. (Passing ``bytes`` is
            accepted by the annotation but currently raises ``TypeError`` when
            iterating bytes integers against ``string.printable``.)
        min: Minimum length of extracted printable strings. Defaults to 4.

    Yields:
        Printable strings of length ``>= min`` found in the file.

    Examples:
        >>> import tempfile
        >>> with tempfile.TemporaryDirectory() as temp:
        ...     p = Path(temp) / 'blob.bin'
        ...     _ = p.write_bytes(b'\\x00\\x01hello\\x00ab\\x00world')
        ...     list(strings(p, min=4))
        ['hello', 'world']
    """
    def strings_iter(fp: T.IO):
        result = ""
        for c in fp.read():
            if c in string.printable:
                result += c
                continue
            if len(result) >= min:
                yield result
            result = ""
        if len(result) >= min:  # catch result at EOF
            yield result
    match path:
        case data if type(path) is bytes:
            yield from strings_iter(io.BytesIO(data))
        case path:
            with Path(path).expanduser().open(errors="ignore") as fp:
                yield from strings_iter(fp)

def get_string_content(path: Path, min=4):
    return pipe(
        path,
        strings(min=min),
        '\n'.join,
    )

@ensure_paths
def detect_encoding(path: Path):
    """Detects character encoding metadata for the leading chunk of ``path``.

    Reads the first 1024 bytes via ``get_starting_chunk`` and passes them to
    ``charset_normalizer.detect``.

    Args:
        path: Target file path (normalized via ``ensure_paths``).

    Returns:
        Dictionary returned by ``charset_normalizer.detect`` containing keys
        such as ``'encoding'``, ``'language'``, and ``'confidence'``.

    Examples:
        >>> import tempfile
        >>> with tempfile.TemporaryDirectory() as temp:
        ...     p = Path(temp) / 'hello.txt'
        ...     _ = p.write_text('hello world', encoding='utf-8')
        ...     res = detect_encoding(p)
        ...     res['encoding'] in {'ascii', 'utf_8', 'utf-8'}
        True
    """
    return pipe(
        path,
        get_starting_chunk,
        charset_normalizer.detect,
    )

@curry
def is_binary_string(bytes_to_check, *, null_ratio=NULL_RATIO):
    """Heuristically determines whether ``bytes_to_check`` is binary data.

    Uses printable/control character ratios, gzip detection, ``chardet``
    encoding checks, and presence of ``0x00`` / ``0xff`` bytes to distinguish
    binary payloads from text.

    Args:
        bytes_to_check: Byte sequence to inspect. Empty ``bytes`` is treated as
            text (returns ``False``).
        null_ratio: Unused keyword parameter retained for threshold
            compatibility. Defaults to ``NULL_RATIO``.

    Returns:
        ``True`` if ``bytes_to_check`` appears to be binary data, otherwise
        ``False``.

    Examples:
        >>> is_binary_string(b'plain text\\n')
        False
        >>> is_binary_string(b'\\x00\\x01\\x02\\x03' * 5)
        True
    """

    # Empty files are considered text files
    if not bytes_to_check:
        return False

    # Now check for a high percentage of ASCII control characters
    # Binary if control chars are > 30% of the string
    low_chars = bytes_to_check.translate(None, _printable_ascii)
    nontext_ratio1 = float(len(low_chars)) / float(len(bytes_to_check))
    log.debug('nontext_ratio1: %(nontext_ratio1)r', locals())

    # and check for a low percentage of high ASCII characters:
    # Binary if high ASCII chars are < 5% of the string
    # From: https://en.wikipedia.org/wiki/UTF-8
    # If the bytes are random, the chances of a byte with the high bit set
    # starting a valid UTF-8 character is only 6.64%. The chances of finding 7
    # of these without finding an invalid sequence is actually lower than the
    # chance of the first three bytes randomly being the UTF-8 BOM.

    high_chars = bytes_to_check.translate(None, _printable_high_ascii)
    nontext_ratio2 = float(len(high_chars)) / float(len(bytes_to_check))
    log.debug('nontext_ratio2: %(nontext_ratio2)r', locals())

    if nontext_ratio1 > 0.90 and nontext_ratio2 > 0.90:
        return True

    if is_gzip(bytes_to_check):
        log.debug('detected gzip file')
        return True

    is_likely_binary = (
        (nontext_ratio1 > 0.3 and nontext_ratio2 < 0.05) or
        (nontext_ratio1 > 0.8 and nontext_ratio2 > 0.8)
    )
    log.debug('is_likely_binary: %(is_likely_binary)r', locals())

    # then check for binary for possible encoding detection with chardet
    log.debug('checking encoding...')
    encoding = chardet.detect(bytes_to_check)
    log.debug(f'encoding: {encoding}')

    ascii_detected = False
    no_encoding = False
    match encoding:
        case {'confidence': 1.0, 'encoding': 'ascii'}:
            # if it's 100% decodable as ASCII, then it's not binary
            return False
        case {'encoding': 'ascii'}:
            ascii_detected = True
        case {'encoding': None, 'confidence': 0}:
            no_encoding = True

    if no_encoding:
        log.debug(
            'no encoding found'
        )
        return True

    # finally use all the check to decide binary or text
    decodable_as_unicode = False
    match encoding, ascii_detected:
        case {'confidence': conf}, False if conf > 0.9:
            try:
                bytes_to_check.decode(encoding=encoding['encoding'])
                decodable_as_unicode = True
            except LookupError:
                log.debug('failure: could not look up encoding %(encoding)s',
                            encoding)
            except UnicodeDecodeError:
                log.debug('failure: decodable_as_unicode: '
                            '%(decodable_as_unicode)r', locals())

    log.debug(
        f'decodable_as_unicode: {decodable_as_unicode}'
    )
    if decodable_as_unicode:
        return False

    if is_likely_binary:
        return True

    has_nulls = b'\x00' in bytes_to_check
    has_max = b'\xff' in bytes_to_check
    if has_nulls or has_max:
        log.debug(
            f'NULL bytes detected: {has_nulls}'
        )
        log.debug(
            f'MAX bytes detected: {has_max}'
        )
        return True

    return False

@curry
def is_binary(filename, *, null_ratio=NULL_RATIO):
    """Checks whether the file at ``filename`` appears to be binary.

    Reads the first 1024 bytes with ``get_starting_chunk`` and evaluates them
    with ``is_binary_string``.

    Args:
        filename: File path (``str`` or ``Path``) to inspect.
        null_ratio: Unused keyword parameter kept for parity with
            ``is_binary_string``. Defaults to ``NULL_RATIO``.

    Returns:
        ``True`` if the file's leading chunk appears to be binary, otherwise
        ``False``.

    Examples:
        >>> import tempfile
        >>> with tempfile.TemporaryDirectory() as temp:
        ...     txt = Path(temp) / 'a.txt'
        ...     raw = Path(temp) / 'b.bin'
        ...     _ = txt.write_text('hello world')
        ...     _ = raw.write_bytes(b'\\x00\\x01\\x02\\x03' * 5)
        ...     (is_binary(txt), is_binary(raw))
        (False, True)
    """
    log.debug('is_binary: %(filename)r', locals())

    # Check if the file extension is in a list of known binary types
#     binary_extensions = ['.pyc', ]
#     for ext in binary_extensions:
#         if filename.endswith(ext):
#             return True

    # Check if the starting chunk is a binary string
    chunk = get_starting_chunk(filename)
    return is_binary_string(chunk)
