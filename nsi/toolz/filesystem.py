import os
from pathlib import Path
import inspect
import itertools
import tempfile # noqa
import typing as T
from datetime import datetime
import functools
import pprint

from pymaybe import Nothing
import chardet
import charset_normalizer
from toolz.functoolz import compose_left, compose

from .common import (
    pipe, call, concatv, vmapcat, curry, map, filter, vfilter, do,
    new_log, splitlines, merge, memoize, deref, is_seq, vmap, vcall, noop,
)

TV = T.TypeVar('TV')
PS = T.ParamSpec('PS')

log = new_log(__name__)

__all__ = [
    # filesystem
    'POS_PARAM_KINDS', 'backup_path', 'check_parents_for_file', 
    'ensure_paths', 'ensure_paths_curry', 'glob',
    'is_path', 'newer', 'older', 'binpeek', 'read_text', 'read_bytes',
    'slurp', 'slurpb', 'slurpblines', 'slurplines', 'slurpbchunks',
    'to_paths', 'walk', 'walkmap', 'convert_utf8', 'writeline', 
    'stat', 'mstat', 'ctime', 'mtime', 'atime', 'file_size',
    'mkdir', 'mkdirp', 'file_cache',
]

# ----------------------------------------------------------------------
#
# File operations
#
# ----------------------------------------------------------------------

def check_parents_for_file(name, start_dir=Path('.'), *, default=Nothing()):
    """Searches ``start_dir`` and its ancestors for a file or directory.

    Expands ``~`` in ``start_dir`` and checks ``base / name`` starting at
    ``start_dir`` and walking up ``start_dir.parents``.

    Args:
        name: File or directory name (or relative path) to look for.
        start_dir: Starting directory for the upward search. Defaults to
            ``Path('.')``.
        default: Fallback value returned if no matching path exists. Defaults
            to ``Nothing()``.

    Returns:
        The first existing ``Path(base, name)``, or ``default`` if not found.

    Examples:
        >>> with tempfile.TemporaryDirectory() as temp:
        ...     root = Path(temp)
        ...     sub = root / 'a' / 'b'
        ...     sub.mkdir(parents=True)
        ...     target = root / 'marker.txt'
        ...     _ = target.write_text('ok')
        ...     check_parents_for_file('marker.txt', sub) == target
        True
        >>> check_parents_for_file('unlikely_missing_file_xyz', default=None)
    """
    start_path = Path(start_dir).expanduser()
    directories = concatv([start_path], start_path.parents)
    for base in directories:
        path = Path(base, name)
        if path.exists():
            return path
    return default

def to_paths(*paths):
    """Converts positional path arguments into a tuple of ``Path`` objects.

    Args:
        *paths: One or more path strings or ``Path`` objects.

    Returns:
        A ``tuple`` of ``pathlib.Path`` instances.

    Examples:
        >>> to_paths('a.txt', Path('b.txt'))
        (PosixPath('a.txt'), PosixPath('b.txt'))
    """
    return pipe(paths, map(Path), tuple)

def is_path_type(t):
    return t in {
        T.Union[str, Path], Path
    }

def is_path(obj):
    """Checks whether ``obj`` is a ``Path`` or ``str`` instance.

    Args:
        obj: Object to inspect.

    Returns:
        ``True`` if ``isinstance(obj, (Path, str))``, otherwise ``False``.

    Examples:
        >>> is_path('foo/bar.txt')
        True
        >>> is_path(Path('.'))
        True
        >>> is_path(123)
        False
    """
    if isinstance(obj, (Path, str)):
        return True
    return False

POS_PARAM_KINDS = {
    inspect.Parameter.POSITIONAL_ONLY,
    inspect.Parameter.POSITIONAL_OR_KEYWORD,
    inspect.Parameter.VAR_POSITIONAL,
}

@curry
def ensure_paths(func, *, expanduser: bool=True, resolve: bool=False):
    """Decorator converting path-annotated arguments into ``Path`` objects.

    Inspects ``func``'s signature for parameters annotated as ``Path`` or
    ``Union[str, Path]`` and converts truthy argument values to ``Path``.
    By default, ``.expanduser()`` is called on converted paths.

    Args:
        func: Callable whose path-annotated parameters should be normalized.
        expanduser: Whether to call ``.expanduser()`` on converted ``Path``
            arguments. Defaults to ``True``.
        resolve: Whether to call ``.resolve()`` on converted keyword path
            arguments. Defaults to ``False``.

    Returns:
        A wrapped callable with normalized path arguments.

    Examples:
        >>> @ensure_paths
        ... def f(a: T.Union[str, Path]):
        ...     print(a.stem)
        ...     print(a.suffix)
        >>> f('path.txt')
        path
        .txt
        >>> f(Path('path.txt'))
        path
        .txt
    """
    path_params = {
        name: (i, param)
        for i, (name, param)
        in enumerate(inspect.signature(func).parameters.items())
        if is_path_type(param.annotation)
    }

    pos_params = {
        i: (name, param)
        for name, (i, param) in path_params.items()
        if param.kind in POS_PARAM_KINDS
    }

    @functools.wraps(func)
    def path_arg_converter(*args, **kwargs):
        pos = [i for i in pos_params if i < len(args)]

        args = list(args)
        for i in pos:
            # log.debug(f'ensure_paths: arg {i} {args[i]}')
            if args[i]:
                args[i] = Path(args[i])
                if expanduser:
                    args[i] = args[i].expanduser()
        for k, v in kwargs.items():
            if k in path_params:
                if kwargs[k]:
                    kwargs[k] = Path(v)
                    if expanduser:
                        kwargs[k] = kwargs[k].expanduser()
                    if resolve:
                        kwargs[k] = kwargs[k].resolve()
        return func(*args, **kwargs)
    return path_arg_converter

ensure_paths_curry = compose(
    curry,
    ensure_paths,
)

@ensure_paths_curry
def glob(glob_expr: str, path: Path):
    """Globs ``path`` using ``glob_expr`` (curried).

    Args:
        glob_expr: Relative glob pattern passed to ``Path.glob``.
        path: Base directory path (normalized via ``ensure_paths_curry``).

    Returns:
        A generator yielding matching ``Path`` objects.

    Examples:
        >>> with tempfile.TemporaryDirectory() as temp:
        ...     root = Path(temp)
        ...     _ = (root / 'a.txt').write_text('')
        ...     _ = (root / 'b.log').write_text('')
        ...     [p.name for p in pipe(root, glob('*.txt'))]
        ['a.txt']
    """
    return path.glob(glob_expr)

class FileMemo(T.TypedDict):
    dt: datetime
    value: T.Any

_file_caches: T.Dict[Path, FileMemo] = {}
def file_cache_memo(path: str | Path):
    path = Path(path).expanduser().resolve()
    return _file_caches.setdefault(path, {'dt': datetime(2,1,1), 
                                          'value': None})
def get_params(func: T.Callable) -> T.Dict[str, T.Tuple[int, inspect.Parameter]]:
    return {
        name: (i, param)
        for i, (name, param)
        in enumerate(inspect.signature(func).parameters.items())
    }

def file_cache(path: str | Path | T.Callable):
    """Decorator caching a function's return value against a file's mtime.

    Recomputes the decorated function whenever the tracked file's
    modification time (``st_mtime``) is newer than the cached timestamp.
    ``path`` may be either a fixed path or a callable accepting a subset of
    the decorated function's parameter names and returning a ``Path``.

    Args:
        path: Fixed file path (``str`` or ``Path``) or a callable returning a
            ``Path`` computed from matching arguments of the wrapped function.

    Returns:
        A decorator wrapping the target function with file-mtime memoization.

    Examples:
        >>> with tempfile.TemporaryDirectory() as temp:
        ...     p = Path(temp) / 'data.txt'
        ...     _ = p.write_text('v1')
        ...     calls = []
        ...     @file_cache(p)
        ...     def load():
        ...         calls.append(1)
        ...         return p.read_text()
        ...     first_val = load()
        ...     second_val = load()
        ...     (first_val, second_val, len(calls))
        ('v1', 'v1', 1)
    """
    if callable(path):
        path_func = path
        path_params = get_params(path_func)

        def decorator(func):
            func_params = get_params(func)
            shared = set(func_params) & set(path_params)
            sig = inspect.signature(func)
            functools.wraps(func)
            def wrapper(*a, **kw):
                bound = sig.bind(*a, **kw)
                bound.apply_defaults()
                args = {
                    k: bound.arguments[k]
                    for k in shared
                }
                path: Path = path_func(**args)
                memo = file_cache_memo(path)
                if path.exists() and memo:
                    if memo['dt'].timestamp() > path.stat().st_mtime:
                        return memo['value']
                memo['value'] = func(*a, **kw)
                memo['dt'] = datetime.now()
                return memo['value']
            return wrapper
        return decorator
    else:
        path = Path(path).expanduser().resolve()

        def decorator(func):
            functools.wraps(func)
            def wrapper(*a, **kw):
                memo = file_cache_memo(path)
                if memo:
                    if memo['dt'].timestamp() > path.stat().st_mtime:
                        return memo['value']
                memo['value'] = func(*a, **kw)
                memo['dt'] = datetime.now()
                return memo['value']
            return wrapper
        return decorator

@ensure_paths
def walk(path: Path, resolve: bool = True, skip_dirs: T.Optional[T.Sequence[str]] = None):
    """Yields ``Path`` objects for all files under ``path`` via ``os.walk``.

    Args:
        path: Root directory path to traverse.
        resolve: Unused parameter retained for signature compatibility.
            Defaults to ``True``.
        skip_dirs: Optional sequence of directory path strings to prune from
            traversal. Defaults to ``None``.

    Yields:
        ``Path`` instances for each file encountered under ``path``.

    Examples:
        >>> with tempfile.TemporaryDirectory() as temp:
        ...     root = Path(temp)
        ...     Path(root, 'a', 'b').mkdir(parents=True)
        ...     _ = Path(root, 'a', 'a.txt').write_text('')
        ...     _ = Path(root, 'a', 'b', 'b.txt').write_text('')
        ...     paths = sorted(walk(root))
        >>> paths == sorted([
        ...     Path(root, 'a', 'a.txt'),
        ...     Path(root, 'a', 'b', 'b.txt'),
        ... ])
        True
    """
    skip_dirs = set(skip_dirs or [])
    for root, dirs, files in os.walk(path):
        assert str(Path(root)) not in skip_dirs
        for i, d in tuple(enumerate(dirs)):
            str_d = str(Path(root, d))
            if str_d in skip_dirs:
                log.info(f'Removing {str_d}')
                dirs.remove(d)
        yield from [Path(root, f) for f in files]

@curry
def walkmap(func, root):
    """Maps ``func`` over every file ``Path`` yielded by ``walk(root)``.

    Args:
        func: Callable invoked with each file ``Path``.
        root: Root directory path passed to ``walk``.

    Returns:
        A ``map`` iterator yielding ``func(path)`` for each file under
        ``root``.

    Examples:
        >>> with tempfile.TemporaryDirectory() as temp:
        ...     root = Path(temp)
        ...     _ = (root / 'a.txt').write_text('hello')
        ...     pipe(root, walkmap(lambda p: p.read_text()), list)
        ['hello']
    """
    return pipe(
        walk(root),
        map(func),
    )


@ensure_paths
def read_text(path: T.Union[str, Path]):
    """Reads a file as text using automatic encoding detection with fallbacks.

    Detects encoding from the first 1024 bytes using ``charset_normalizer``
    (using UTF-8 when confidence <= 0.8 or ASCII is detected). On
    ``UnicodeDecodeError``, falls back to ``cp1252`` and then UTF-8 with
    ``errors='ignore'``. Also exported under the alias ``slurp``.

    Args:
        path: File path (``str`` or ``Path``) to read.

    Returns:
        Decoded text contents of the file.

    Examples:
        >>> with tempfile.TemporaryDirectory() as temp:
        ...     path = Path(temp) / 'test.txt'
        ...     _ = path.write_text('file content')
        ...     pipe(path, read_text)
        'file content'
    """
    encoding = 'utf-8'
    with path.open('rb') as rfp:
        test_bytes = rfp.read(1024)
        # result = chardet.detect(test_bytes)
        result = charset_normalizer.detect(test_bytes)
        log.debug(f'read_text: chardet result {result}')
        if result['confidence'] > 0.8:
            encoding = result['encoding']
    if encoding == 'ascii':
        encoding = 'utf-8'
    try:
        return path.read_text(encoding)
    except UnicodeDecodeError as unicode_err:
        try:
            log.debug(
                f'  ... ran into Unicode errors. Trying cp1252 encoding for {path}'
            )
            encoding = 'cp1252'
            return path.read_text(encoding)
        except:
            log.exception(
                f'Tried to decode {repr(test_bytes[:20])} from'
                f' {path} using {encoding} encoding.  Giving up and ignoring'
                ' errors. THERE WILL BE DATA LOSS.'
            )
            return path.read_text('utf-8', errors='ignore')
    
slurp = read_text

@curry
@ensure_paths
def slurplines(path: Path, n: int = None, **open_kw):
    """Yields up to ``n`` lines from a text file with trailing ``'\\n'`` stripped.

    On ``UnicodeDecodeError``, retries with ``encoding='cp1252'`` and then
    ``errors='ignore'``.

    Args:
        path: File path to read.
        n: Maximum number of lines to yield, or ``None`` for all lines.
            Defaults to ``None``.
        **open_kw: Additional keyword arguments forwarded to ``Path.open``.

    Yields:
        Lines from ``path`` with trailing ``'\\n'`` removed.

    Examples:
        >>> with tempfile.TemporaryDirectory() as temp:
        ...     p = Path(temp) / 'lines.txt'
        ...     _ = p.write_text('a\\nb\\nc\\n')
        ...     list(slurplines(p, n=2))
        ['a', 'b']
    """
    def merge_kws(**kw):
        return merge(open_kw, kw)
    
    try:
        with path.open(**open_kw) as rfp:
            for i, line in enumerate(rfp):
                if n is not None and i == n:
                    break
                yield line.rstrip('\n')
    except UnicodeDecodeError as unicode_err:
        try:
            encoding = 'cp1252'
            log.debug(
                f'  ... ran into Unicode errors. Trying cp1252 encoding for {path}'
            )
            yield from slurplines(path, n=n, **merge_kws(encoding=encoding))
        except:
            log.exception(
                f'Tried to decode {path} using {encoding} encoding.'
                '  Giving up and ignoring errors. THERE WILL BE DATA LOSS.'
            )
            yield from slurplines(path, n=n, **merge_kws(errors='ignore'))


@curry
@ensure_paths
def writeline(path: Path, line: str, **open_kw):
    """Appends ``line`` followed by a newline to a cached append handle.

    Opens ``path`` in ``'a'`` mode on first write and caches the open file
    object in ``_writeline_path_fp`` for subsequent calls.

    Args:
        path: Destination file path.
        line: Text line to append (a trailing ``'\\n'`` is added).
        **open_kw: Keyword arguments passed to ``Path.open`` when opening
            ``path`` for the first time.

    Returns:
        None.

    Examples:
        >>> with tempfile.TemporaryDirectory() as temp:
        ...     p = Path(temp) / 'out.txt'
        ...     writeline(p, 'hello')
        ...     _writeline_path_fp.pop(p).close()
        ...     p.read_text()
        'hello\\n'
    """
    if path not in _writeline_path_fp:
        _writeline_path_fp[path] = path.open(
            'a', **open_kw
        )
    _writeline_path_fp[path].write(f'{line}\n')
_writeline_path_fp = {}

@ensure_paths
def read_bytes(path: T.Union[str, Path]):
    """Reads the entire contents of ``path`` as ``bytes``.

    Also exported under the alias ``slurpb``.

    Args:
        path: File path (``str`` or ``Path``) to read.

    Returns:
        Raw ``bytes`` contents of the file.

    Examples:
        >>> with tempfile.TemporaryDirectory() as temp:
        ...     path = Path(temp) / 'test.txt'
        ...     _ = path.write_text('file content')
        ...     pipe(path, read_bytes)
        b'file content'
    """
    return path.read_bytes()
slurpb = read_bytes

@ensure_paths
def slurpblines(path: Path, n: int = None):
    """Yields up to ``n`` binary lines from ``path`` without trailing ``b'\\n'``.

    Args:
        path: File path to read in binary mode.
        n: Maximum number of lines to yield, or ``None`` for all lines.
            Defaults to ``None``.

    Yields:
        Byte strings for each line with trailing ``b'\\n'`` removed.

    Examples:
        >>> with tempfile.TemporaryDirectory() as temp:
        ...     p = Path(temp) / 'data.bin'
        ...     _ = p.write_bytes(b'x\\ny\\nz\\n')
        ...     list(slurpblines(p, n=2))
        [b'x', b'y']
    """
    with path.open('rb') as rfp:
        for i, line in enumerate(rfp):
            if n is not None and i == n:
                break
            yield line.rstrip(b'\n')

@ensure_paths
def slurpbchunks(size: int, path: Path, n: int = None):
    """Yields binary chunks of up to ``size`` bytes from ``path``.

    Args:
        size: Maximum number of bytes per chunk passed to ``rfp.read(size)``.
        path: File path to read in binary mode.
        n: Unused parameter kept for signature parity. Defaults to ``None``.

    Yields:
        Non-empty ``bytes`` chunks of length up to ``size``.

    Examples:
        >>> with tempfile.TemporaryDirectory() as temp:
        ...     p = Path(temp) / 'data.bin'
        ...     _ = p.write_bytes(b'abcdef')
        ...     list(slurpbchunks(2, p))
        [b'ab', b'cd', b'ef']
    """
    with path.open('rb') as rfp:
        while chunk := rfp.read(size):
            yield chunk

@curry
@ensure_paths
def binpeek(nbytes: int, path: Path):
    """Reads and returns the first ``nbytes`` bytes from ``path`` (curried).

    Args:
        nbytes: Maximum number of leading bytes to read.
        path: File path to read in binary mode.

    Returns:
        Up to ``nbytes`` leading ``bytes`` from ``path``.

    Examples:
        >>> with tempfile.TemporaryDirectory() as temp:
        ...     p = Path(temp) / 'data.bin'
        ...     _ = p.write_bytes(b'abcdef')
        ...     binpeek(3, p)
        b'abc'
    """
    with path.open('rb') as rfp:
        return rfp.read(nbytes)

@ensure_paths
def stat(path: Path):
    """Returns ``os.stat_result`` for ``path`` via ``Path.stat()``.

    Args:
        path: Target filesystem path.

    Returns:
        The ``os.stat_result`` for ``path``.

    Examples:
        >>> with tempfile.TemporaryDirectory() as temp:
        ...     p = Path(temp) / 'f.txt'
        ...     _ = p.write_bytes(b'abc')
        ...     stat(p).st_size
        3
    """
    return path.stat()

@memoize
@ensure_paths
def mstat(path: Path):
    """Returns a memoized ``os.stat_result`` for ``path``.

    Args:
        path: Target filesystem path.

    Returns:
        Cached ``os.stat_result`` for ``path``.

    Examples:
        >>> with tempfile.TemporaryDirectory() as temp:
        ...     p = Path(temp) / 'f.txt'
        ...     _ = p.write_bytes(b'abc')
        ...     mstat(p).st_size
        3
    """
    return path.stat()

ctime = compose_left(
    stat, deref('st_ctime'), datetime.fromtimestamp,
)
mtime = compose_left(
    stat, deref('st_mtime'), datetime.fromtimestamp,
)
atime = compose_left(
    stat, deref('st_atime'), datetime.fromtimestamp,
)
file_size = compose_left(
    stat, deref('st_size'),
)

Pathlike = T.Union[str, Path]
OneOrMorePaths = T.Union[Pathlike, T.Sequence[Pathlike]]

def time_compare(compare_f: T.Callable[[Pathlike, Pathlike], bool], 
                 path: OneOrMorePaths, test: OneOrMorePaths):
    '''Is the path newer than the test path?

    '''
    paths = [path] if not is_seq(path) else path
    tests = [test] if not is_seq(test) else test
        
    return pipe(
        (paths, tests),
        vcall(itertools.product),
        vmap(compare_f),
        all,
    )
        
@curry
def newer(path: OneOrMorePaths, test: OneOrMorePaths):
    """Checks whether ``path`` is newer than ``test`` by ``ctime``.

    Compares every path in ``path`` against every path in ``test`` using
    ``ctime(path) > ctime(test)`` and returns ``True`` only if all pairs pass.

    Args:
        path: Single path or sequence of paths to check.
        test: Single reference path or sequence of reference paths.

    Returns:
        ``True`` if every path in ``path`` has a strictly greater ``ctime``
        than every path in ``test``, otherwise ``False``.

    Examples:
        >>> import time
        >>> with tempfile.TemporaryDirectory() as temp:
        ...     p1 = Path(temp) / 'old.txt'
        ...     _ = p1.write_text('1')
        ...     time.sleep(0.02)
        ...     p2 = Path(temp) / 'new.txt'
        ...     _ = p2.write_text('2')
        ...     (newer(p2, p1), newer(p1, p2))
        (True, False)
    """
    return time_compare(
        lambda path, test: ctime(path) > ctime(test),
        path, test,
    )

@curry
def older(path: OneOrMorePaths, test: OneOrMorePaths):
    """Checks whether ``path`` is older than ``test`` by ``ctime``.

    Compares every path in ``path`` against every path in ``test`` using
    ``ctime(path) < ctime(test)`` and returns ``True`` only if all pairs pass.

    Args:
        path: Single path or sequence of paths to check.
        test: Single reference path or sequence of reference paths.

    Returns:
        ``True`` if every path in ``path`` has a strictly smaller ``ctime``
        than every path in ``test``, otherwise ``False``.

    Examples:
        >>> import time
        >>> with tempfile.TemporaryDirectory() as temp:
        ...     p1 = Path(temp) / 'old.txt'
        ...     _ = p1.write_text('1')
        ...     time.sleep(0.02)
        ...     p2 = Path(temp) / 'new.txt'
        ...     _ = p2.write_text('2')
        ...     (older(p1, p2), older(p2, p1))
        (True, False)
    """
    return time_compare(
        lambda path, test: ctime(path) < ctime(test),
        path, test,
    )

@ensure_paths
def backup_path(path: Path):
    """Builds a timestamped backup ``Path`` sibling based on ``ctime(path)``.

    Formats the filename as ``backup-<stem>-<YYYY-MM-DD_HHMMSS><suffix>`` in
    ``path.parent``.

    Args:
        path: Existing file path whose ``ctime`` provides the timestamp.

    Returns:
        A ``Path`` for the generated backup filename in ``path.parent``.

    Examples:
        >>> with tempfile.TemporaryDirectory() as temp:
        ...     p = Path(temp) / 'notes.txt'
        ...     _ = p.write_text('hi')
        ...     bp = backup_path(p)
        ...     (bp.parent == p.parent, bp.name.startswith('backup-notes-'))
        (True, True)
    """
    path = Path(path)
    dt = ctime(path)
    return Path(
        path.parent,
        ''.join((
            'backup',
            '-',
            path.stem,
            '-',
            dt.strftime('%Y-%m-%d_%H%M%S'),
            path.suffix
        ))
    )
    
@ensure_paths
def convert_utf8(path: Path):
    """Re-encodes a file in place to UTF-8 using ``read_text``.

    Reads ``path`` via ``read_text`` (auto-detecting encoding with fallbacks)
    and writes the decoded text back using ``Path.write_text``.

    Args:
        path: Target file path to rewrite as UTF-8.

    Returns:
        The number of characters written (returned by ``Path.write_text``).

    Examples:
        >>> with tempfile.TemporaryDirectory() as temp:
        ...     p = Path(temp) / 'latin1.txt'
        ...     _ = p.write_bytes('café'.encode('cp1252'))
        ...     _ = convert_utf8(p)
        ...     p.read_text(encoding='utf-8')
        'café'
    """
    return pipe(
        path,
        read_text,
        path.write_text,
    )

@curry
@ensure_paths
def mkdir(path: Path, **kwargs):
    """Creates a directory at ``path`` using ``Path.mkdir`` (curried).

    Args:
        path: Directory path to create.
        **kwargs: Keyword arguments forwarded to ``Path.mkdir`` (such as
            ``parents`` or ``exist_ok``).

    Returns:
        None.

    Examples:
        >>> with tempfile.TemporaryDirectory() as temp:
        ...     target = Path(temp) / 'a' / 'b'
        ...     mkdir(target, parents=True, exist_ok=True)
        ...     target.is_dir()
        True
    """
    path.mkdir(**kwargs)

mkdirp = mkdir(exist_ok=True, parents=True)
