from argparse import ArgumentError
from calendar import c
from pathlib import Path
import random
import traceback
import logging
import functools
import pprint
import builtins
import collections
import textwrap
import inspect
import types
import statistics
import importlib
from click import Argument
import multipledispatch
import io
import itertools
from typing import *

from pymaybe import maybe as _maybe, Nothing
import chardet

maybe = _maybe

try:
    from cytoolz.curried import *             # type: ignore
except ImportError:
    from toolz.curried import (
        accumulate, apply, assoc, assoc_in, comp,
        complement, compose, compose_left, concat, concatv,
        cons, count, countby, curry, diff,
        dissoc, do, drop, excepts, filter,
        first, flip, frequencies, get, get_in,
        groupby, identity, interleave, interpose, isdistinct,
        isiterable, itemfilter, itemmap, iterate, join,
        juxt, keyfilter, keymap, last, map,
        mapcat, memoize, merge, merge_sorted, merge_with,
        nth, operator, partial, partition, partition_all,
        partitionby, peek, peekn, pipe, pluck,
        reduce, reduceby, remove, second,
        sliding_window, sorted, tail, take, take_nth,
        thread_first, thread_last, topk, unique, update_in,
        valfilter, valmap,
    )

from ..logging import new_log

__all__ = [
    'new_log',

    # toolz.curried
    'accumulate', 'apply', 'assoc', 'assoc_in', 'comp',
    'complement', 'compose', 'compose_left', 'concat', 'concatv',
    'cons', 'count', 'countby', 'curry', 'diff',
    'dissoc', 'do', 'drop', 'excepts', 'filter',
    'first', 'flip', 'frequencies', 'get', 'get_in',
    'groupby', 'identity', 'interleave', 'interpose', 'isdistinct',
    'isiterable', 'itemfilter', 'itemmap', 'iterate', 'join',
    'juxt', 'keyfilter', 'keymap', 'last', 'map',
    'mapcat', 'memoize', 'merge', 'merge_sorted', 'merge_with',
    'nth', 'operator', 'partial', 'partition', 'partition_all',
    'partitionby', 'peek', 'peekn', 'pipe', 'pluck',
    'reduce', 'reduceby', 'reject', 'remove', 'second',
    'sliding_window', 'sorted', 'tail', 'take', 'take_nth',
    'thread_first', 'thread_last', 'topk', 'unique', 'update_in',
    'valfilter', 'valmap',


    # common
    'as_tuple', 'as_dict', 'call', 'callif', 'cat_to_set', 'concat_t', 'cconcat', 
    'cconcatv', 'concatv_t', 'contains', 'cprint', 'deref', 'ref', 'mref', 'dispatch', 
    'do_error', 'do_info', 'do_debug', 'do_log', 'do_slice', 'error_raise', 'endswith',
    'filter_t', 'find', 'first_true',
    'flatdict', 'float_or_zero', 'get_t', 'help_text',
    'index', 'is_dict', 'is_float', 'is_indexable', 'is_int', 'is_numeric',
    'is_none', 'is_not_dict', 'is_not_seq', 'is_not_string', 'is_seq',
    'is_some', 'is_not_none', 'is_str', 'items', 'values', 'keys', 
    'log_lines', 'log_obj', 
    'lower', 'map_t', 'map_to_set', 'mapdo', 'mapif', 
    'maybe', 'fmaybe', 'maybe_call',
    'max', 'maybe_first', 'maybe_float', 'maybe_int', 'maybe_last',
    'maybe_max', 'maybe_min', 'maybe_pipe', 'maybe_second', 'min',
    'mini_tb', 'setglobal', 'setlocal', 'noop', 'replace', 'sc_juxt',
    'select', 'seti', 'seti_t', 'short_circuit', 'shuffled',
    'sort_by', 'sorted', 'split', 'splitlines', 'starmap', 'startswith',
    'strip', 'to_io', 'to_bytes', 'to_str', 'upper', 'val',
    'vcall', 'vcallif', 'vdo', 'vfilter', 'vfind',
    'vgroupby', 'vindex', 'vitemmap', 'vkeymap', 'vmap', 'mapget', 'mget',
    'vmapcat', 'vmapdo', 'vmapif', 'vseti', 'vseti_t',
    'vvalmap', 'wrap_text', 'maybe_mean', 'maybe_median', 'maybe_mode',
    'most_common',
]

dispatch = multipledispatch.dispatch

# ----------------------------------------------------------------------
#
# Logging operations
#
# ----------------------------------------------------------------------

log = new_log(__name__)

@curry
def log_lines(log_function, lines):
    """Logs non-empty lines individually using ``log_function``.

    Splits each item in ``lines`` via ``splitlines``, filters out empty lines,
    invokes ``log_function`` on each line, and returns the logged lines as a
    tuple.

    Args:
        log_function: Callable accepting a single line string (for example,
            ``log.info``).
        lines: Iterable of streamable inputs (``str``, ``bytes``, or file-like
            objects) containing lines to log.

    Returns:
        A tuple of the non-empty line strings passed to ``log_function``.

    Examples:
        >>> logged = []
        >>> log_lines(logged.append, ['first\\n\\nsecond\\n'])
        ('first', 'second')
        >>> logged
        ['first', 'second']
    """
    return pipe(
        lines,
        mapcat(splitlines),
        filter(None),
        mapdo(log_function),
    )

def log_obj(log_function: Callable[[str], None], obj: Any):
    """Pretty-prints an object and logs each non-empty line.

    Formats ``obj`` with ``pprint.pformat``, splits the resulting text into
    lines, and passes them to ``log_lines(log_function)``.

    Args:
        log_function: Callable accepting a single line string.
        obj: Arbitrary Python object to format and log.

    Returns:
        None.

    Examples:
        >>> logged = []
        >>> log_obj(logged.append, {'a': 1, 'b': 2})
        >>> logged
        ["{'a': 1, 'b': 2}"]
    """
    pipe(
        obj,
        pprint.pformat,
        splitlines,
        log_lines(log_function),
    )

@curry
def error_raise(func, *, pprinter=pprint.pformat):
    """Decorator that logs formatted call arguments before re-raising errors.

    When the wrapped function raises any exception, ``error_raise`` logs the
    positional and keyword arguments using ``log.error`` and re-raises the
    original exception.

    Args:
        func: Function to wrap.
        pprinter: Formatting callable applied to each positional and keyword
            argument value when logging errors. Defaults to ``pprint.pformat``.

    Returns:
        A wrapped function with the same signature as ``func``.

    Examples:
        >>> @error_raise
        ... def fail(x, y=2):
        ...     raise ValueError('bad input')
        >>> fail(1, y=3)
        Traceback (most recent call last):
            ...
        ValueError: bad input
    """
    @functools.wraps(func)
    def raiser(*a, **kw):
        try:
            return func(*a, **kw)
        except:
            kw_str = {
                k: pprinter(v) for k, v in kw.items()
            }
            log.error(
                f'args: \n\n{pprint.pformat([pprinter(o) for o in a])}\n\n'
                f'kwargs: \n\n{pprint.pformat(kw_str)}\n\n'
            )
            raise
    return raiser

def mini_tb(levels=3):
    """Builds a compact multi-line traceback summary for logging.

    Walks back up to ``levels`` stack frames starting from the caller's caller
    and formats each frame as ``- <func> | <filename>:<lineno> | <line>``.

    Args:
        levels: Maximum number of call-stack frames to include. Defaults to 3.

    Returns:
        A string starting with a newline followed by one formatted bullet line
        per collected frame.

    Examples:
        >>> def inner():
        ...     return mini_tb(levels=1)
        >>> def outer():
        ...     return inner()
        >>> '- outer |' in outer()
        True
    """
    frame = inspect.currentframe().f_back
    parents = [frame.f_back]
    for i in range(levels - 1):
        if parents[-1].f_back:
            parents.append(parents[-1].f_back)
        else:
            break
    return '\n' + pipe(
        parents,
        map(inspect.getframeinfo),
        vmap(lambda filen, lnum, fname, lns, i: (
            f'{Path(filen).name}', lnum, fname, lns[i],
        )),
        vmap(lambda path, lnum, fname, line: (
            f'- {fname} | {path}:{lnum} | {line.rstrip()}'
        )),
        '\n'.join,
    )


# ----------------------------------------------------------------------
#
# Curried object access/calling
#
# ----------------------------------------------------------------------

@curry
def ceval(source, globals=None, locals=None):
    '''Curried eval
    '''
    return eval(source, globals, locals)

def _find_shell_frame(frame: types.FrameType | None) -> types.FrameType:
    if frame is None:
        raise RecursionError('Could not find shell frame')
    if frame.f_lineno == 1:
        return frame
    return _find_shell_frame(frame.f_back)

@curry
def setglobal(name: str, value: Any, globals_dict: dict = None):
    """Sets a variable in a global namespace and returns its value.

    This curried function is primarily intended as a pass-through tap inside
    ``pipe`` expressions to capture intermediate values into an interactive
    shell's global namespace (or a specified dictionary) without interrupting
    the pipeline.

    If ``globals_dict`` is not provided, the function walks up the call stack
    via ``_find_shell_frame`` to locate the nearest frame at line 1 (such as an
    interactive shell or top-level module frame) and writes to its
    ``f_globals``.

    Args:
        name: The variable name to assign in the target global namespace.
        value: The value to bind to ``name`` and pass through as the return
            value.
        globals_dict: Optional target dictionary to update instead of looking up
            the caller shell frame's ``f_globals``. Defaults to ``None``.

    Returns:
        The ``value`` argument, unchanged.

    Raises:
        RecursionError: If ``globals_dict`` is ``None`` and no frame with
            ``f_lineno == 1`` can be found on the call stack.

    Examples:
        Direct call storing a value in an explicit dictionary:

        >>> ns = {}
        >>> setglobal('answer', 42, ns)
        42
        >>> ns['answer']
        42

        Using ``setglobal`` curried inside a ``pipe`` to capture an
        intermediate result into an explicit dictionary:

        >>> ns = {}
        >>> pipe(
        ...     [1, 2, 3],
        ...     map(lambda x: x * 2),
        ...     list,
        ...     setglobal('doubled', globals_dict=ns),
        ...     sum,
        ... )
        12
        >>> ns['doubled']
        [2, 4, 6]

        Using ``setglobal`` in a top-level/shell frame without passing
        ``globals_dict``:

        >>> pipe([1, 2, 3], sum, setglobal('total'))
        6
        >>> total
        6
    """
    if globals_dict is None:
        globals_dict = _find_shell_frame(inspect.currentframe()).f_globals
    globals_dict[name] = value
    return value

@curry
def setlocal(name: str, value: Any, locals_dict: dict = None):
    """Sets a variable in a local namespace and returns its value.

    This curried function is primarily intended as a pass-through tap inside
    ``pipe`` expressions to capture intermediate values into a local namespace
    (such as an interactive shell frame's ``f_locals`` or a specified
    dictionary) without interrupting the pipeline.

    If ``locals_dict`` is not provided, the function walks up the call stack
    via ``_find_shell_frame`` to locate the nearest frame at line 1 (such as an
    interactive shell or top-level module frame) and writes to its
    ``f_locals``.

    Args:
        name: The variable name to assign in the target local namespace.
        value: The value to bind to ``name`` and pass through as the return
            value.
        locals_dict: Optional target dictionary to update instead of looking up
            the caller shell frame's ``f_locals``. Defaults to ``None``.

    Returns:
        The ``value`` argument, unchanged.

    Raises:
        RecursionError: If ``locals_dict`` is ``None`` and no frame with
            ``f_lineno == 1`` can be found on the call stack.

    Examples:
        Direct call storing a value in an explicit dictionary (e.g.,
        ``locals()`` or a custom mapping):

        >>> ns = {}
        >>> setlocal('answer', 42, ns)
        42
        >>> ns['answer']
        42

        Using ``setlocal`` curried inside a ``pipe`` to capture an
        intermediate result into an explicit dictionary:

        >>> ns = {}
        >>> pipe(
        ...     [1, 2, 3],
        ...     map(lambda x: x * 2),
        ...     list,
        ...     setlocal('doubled', locals_dict=ns),
        ...     sum,
        ... )
        12
        >>> ns['doubled']
        [2, 4, 6]

        Using ``setlocal`` in a top-level/shell frame without passing
        ``locals_dict``:

        >>> pipe([1, 2, 3], sum, setlocal('local_total'))
        6
        >>> local_total
        6
    """
    if locals_dict is None:
        locals_dict = _find_shell_frame(inspect.currentframe()).f_locals
    locals_dict[name] = value
    return value

def noop(value):
    """Returns the given value unchanged (identity function).

    Yes, we have no banana pudding.

    Args:
        value: Any object to pass through unchanged.

    Returns:
        The ``value`` argument, unchanged.

    Examples:
        >>> noop(1)
        1
        >>> noop('Banana Pudding')
        'Banana Pudding'
    """
    return value

def val(value):
    """Returns a zero-argument callable that always returns ``value``.

    Useful for deferred evaluation in compositions such as ``compose_left``.

    Args:
        value: Value to be returned each time the resulting function is called.

    Returns:
        A zero-argument callable returning ``value``.

    Examples:
        >>> f = compose_left(val('this value'), lambda v: len(v))
        >>> f()
        10
    """
    def returner():
        return value
    return returner


@curry
def ref(attr, obj):
    """Gets one or more attributes from an object (curried ``getattr``).

    Also exported under the alias ``deref``.

    Args:
        attr: Either a single attribute name string, or a sequence of attribute
            names (as determined by ``is_seq``) to retrieve from ``obj``.
        obj: Target object whose attribute(s) are accessed.

    Returns:
        The attribute value if ``attr`` is a single name, or a list of
        attribute values in the same order if ``attr`` is a sequence.

    Raises:
        AttributeError: If an attribute name in ``attr`` does not exist on
            ``obj``.

    Examples:
        >>> class X:
        ...     def __init__(self, x, y=None, z=None):
        ...         self.x = x
        ...         self.y = y
        ...         self.z = z
        >>> pipe(X(1), ref('x'))
        1
        >>> pipe(X(1, 2, 3), ref(['x', 'y', 'z']), tuple)
        (1, 2, 3)
    """
    if is_seq(attr):
        return [getattr(obj, a) for a in attr]
    return getattr(obj, attr)
deref = ref

@curry
def mref(attr, iterable):
    """Maps ``deref(attr)`` across every object in an iterable.

    Args:
        attr: Attribute name or sequence of attribute names passed to ``deref``.
        iterable: Iterable of objects from which to extract ``attr``.

    Returns:
        A map iterator yielding the extracted attribute value(s) for each item.

    Examples:
        >>> class X:
        ...     def __init__(self, x):
        ...         self.x = x
        >>> pipe([X(1), X(5)], mref('x'), tuple)
        (1, 5)
    """
    return pipe(
        iterable,
        map(deref(attr)),
    )


def call(method_name, *a, **kw):
    """Creates a callable that invokes a named method on a given object.

    Args:
        method_name: Name of the method to look up and call on each object.
        *a: Positional arguments forwarded to the method call.
        **kw: Keyword arguments forwarded to the method call.

    Returns:
        A single-argument callable ``caller(obj)`` returning
        ``getattr(obj, method_name)(*a, **kw)``.

    Examples:
        >>> class X:
        ...     def __init__(self, x):
        ...         self.x = x
        ...     def square(self):
        ...         return self.x ** 2
        ...     def mult(self, v):
        ...         return self.x * v
        >>> pipe(X(5), call('square'))
        25
        >>> pipe([X(1), X(5)], map(call('mult', 3)), tuple)
        (3, 15)
    """
    def caller(obj):
        return getattr(obj, method_name)(*a, **kw)
    return caller

@curry
def mcall(method_name, *a, **kw):
    '''Mapped method caller

    Examples:

    >>> class X:
    ...     def __init__(self, x):
    ...         self.x = x
    ...     def square(self):
    ...         return self.x ** 2
    ...     def mult(self, v):
    ...         return self.x * v
    ...
    >>> pipe([X(1), X(5)], mcall('square'), tuple)
    (1, 25)
    >>> pipe([X(1), X(5)], mcall('mult', 3), tuple)
    (3, 15)
    '''
    def iterator(iterable):
        return pipe(
            iterable,
            map(call(method_name, *a, **kw)),
        )
    return iterator
    

@curry
def contains(value, obj):
    """Checks membership ``value in obj`` (curried ``in`` operator).

    Args:
        value: Element or substring to search for.
        obj: Container or sequence supporting membership testing.

    Returns:
        ``True`` if ``value in obj``, otherwise ``False``.

    Examples:
        >>> pipe('a string with asdf', contains('asdf'))
        True
        >>> pipe([1, 2, 3], contains(4))
        False
    """
    return value in obj


# ----------------------------------------------------------------------
#
# Basic type operations
#
# ----------------------------------------------------------------------

def is_str(v):
    """Checks whether ``v`` is an instance of ``str``.

    Args:
        v: Value to inspect.

    Returns:
        ``True`` if ``isinstance(v, str)``, otherwise ``False``.

    Examples:
        >>> is_str('hello')
        True
        >>> is_str(b'hello')
        False
    """
    return isinstance(v, str)
is_not_string = complement(is_str)

@curry
def decode_bytes(data: bytes):
    encoding = 'utf-8'
    result = chardet.detect(data[:1024])
    log.debug(f'decode_bytes: chardet result {result}')
    if result['confidence'] > 0.8:
        encoding = result['encoding']
    try:
        return data.decode(encoding)
    except UnicodeDecodeError as unicode_err:
        log.exception(
            f'Tried to decode {repr(data[:50])} using {encoding} '
            'encoding.  Giving up.'
        )
        return ''

def to_str(content: Any):
    """Converts an object to ``str``, decoding ``bytes`` when needed.

    When ``content`` is ``bytes``, ``decode_bytes`` detects the encoding via
    ``chardet`` (defaulting to UTF-8 if confidence is <= 0.8) and returns
    ``''`` if decoding fails. All other values are converted via ``str()``.

    Args:
        content: Value to convert to a string.

    Returns:
        The decoded or string-converted representation of ``content``.

    Examples:
        >>> to_str(b'hello')
        'hello'
        >>> to_str(123)
        '123'
    """
    match type(content):
        case builtins.bytes:
            return pipe(
                content,
                decode_bytes,
            )
    return str(content)

@curry
def to_bytes(content, encoding='utf-8', errors='ignore'):
    """Converts an object to ``bytes``, encoding text when needed.

    Args:
        content: Value to convert. Existing ``bytes`` are returned unchanged,
            ``str`` values are encoded directly, and other objects are converted
            with ``str(content)`` before encoding.
        encoding: Character encoding name used when encoding strings.
            Defaults to ``'utf-8'``.
        errors: Error handling scheme passed to ``str.encode``. Defaults to
            ``'ignore'``.

    Returns:
        The ``bytes`` representation of ``content``.

    Examples:
        >>> to_bytes('hello')
        b'hello'
        >>> to_bytes(b'raw')
        b'raw'
        >>> to_bytes(42)
        b'42'
    """
    match type(content):
        case builtins.bytes:
            return content
        case builtins.str:
            return content.encode(encoding, errors)
    return str(content).encode(encoding, errors)

def is_dict(d):
    """Checks whether ``d`` is a ``collections.abc.Mapping``.

    Args:
        d: Value to inspect.

    Returns:
        ``True`` if ``d`` is a mapping, otherwise ``False``.

    Examples:
        >>> is_dict({'a': 1})
        True
        >>> is_dict([1, 2])
        False
    """
    return isinstance(d, collections.abc.Mapping)
is_not_dict = complement(is_dict)

def is_indexable(s):
    """Checks whether ``s`` supports indexing via ``__getitem__``.

    Args:
        s: Value to inspect.

    Returns:
        ``True`` if ``s`` defines ``__getitem__``, otherwise ``False``.

    Examples:
        >>> is_indexable([1, 2])
        True
        >>> is_indexable(123)
        False
    """
    return hasattr(s, '__getitem__')

def is_seq(s):
    """Checks whether ``s`` is a non-mapping, non-string/bytes iterable.

    Args:
        s: Value to inspect.

    Returns:
        ``True`` if ``s`` is an ``Iterable`` that is not a ``Mapping``,
        ``str``, or ``bytes``; otherwise ``False``.

    Examples:
        >>> is_seq([1, 2, 3])
        True
        >>> is_seq({'a': 1})
        False
        >>> is_seq('abc')
        False
    """
    return (
        isinstance(s, collections.abc.Iterable)
        and                     # noqa
        (not is_dict(s))
        and                     # noqa
        (not isinstance(s, (str, bytes)))
    )
is_not_seq = complement(is_seq)

def fmaybe(func):
    """Decorator wrapping a function to return a ``pymaybe.Maybe`` safely.

    If the wrapped function raises an ``Exception``, the exception is logged
    and ``Nothing()`` is returned instead. Also exported as ``maybe_call``.

    Args:
        func: Callable to wrap.

    Returns:
        A wrapped function returning ``maybe(func(*a, **kw))`` or ``Nothing()``
        on error.

    Examples:
        >>> safe_div = fmaybe(lambda a, b: a / b)
        >>> safe_div(6, 2)
        3.0
        >>> safe_div(6, 0)
        None
    """
    @functools.wraps(func)
    def maybe_monad(*a, **kw):
        try:
            return maybe(func(*a, **kw))
        except Exception as error:
            logging.exception(
                f'Exception in {func}:\n\n{str(error)[:1000]}'
            )
        return Nothing()
    return maybe_monad
maybe_call = fmaybe

@curry
def maybe_int(value, default=Nothing()):
    """Converts ``value`` to ``int`` if valid, or returns ``default``.

    Uses ``is_int`` so ``float`` inputs are not truncated to integers and
    instead return ``default``.

    Args:
        value: Input value to convert.
        default: Fallback value returned when ``is_int(value)`` is ``False``.
            Defaults to ``Nothing()``.

    Returns:
        ``int(value)`` when ``is_int(value)`` is ``True``, otherwise
        ``default``.

    Examples:
        >>> maybe_int('42')
        42
        >>> maybe_int(3.5, default=0)
        0
    """
    if is_int(value):
        return int(value)
    return default

def is_int(value):
    """Checks whether ``value`` can be converted to ``int`` (excluding floats).

    Args:
        value: Value to test.

    Returns:
        ``True`` if ``value`` is not a ``float`` and ``int(value)`` succeeds;
        otherwise ``False``.

    Examples:
        >>> is_int('10')
        True
        >>> is_int(10.0)
        False
        >>> is_int('abc')
        False
    """
    if type(value) is float:
        return False
    try:
        int(value)
    except ValueError:
        return False
    except TypeError:
        return False
    return True

@curry
def maybe_float(value, default=Nothing()):
    """Converts ``value`` to ``float`` if valid, or returns ``default``.

    Args:
        value: Input value to convert.
        default: Fallback value returned when ``is_float(value)`` is ``False``.
            Defaults to ``Nothing()``.

    Returns:
        ``float(value)`` when ``is_float(value)`` is ``True``, otherwise
        ``default``.

    Examples:
        >>> maybe_float('3.14')
        3.14
        >>> maybe_float('bad', default=0.0)
        0.0
    """
    if is_float(value):
        return float(value)
    return default

float_or_zero = maybe_float(default=0)

def is_float(value):
    """Checks whether ``value`` can be converted to ``float``.

    Args:
        value: Value to test.

    Returns:
        ``True`` if ``float(value)`` succeeds without ``ValueError`` or
        ``TypeError``, otherwise ``False``.

    Examples:
        >>> is_float('3.5')
        True
        >>> is_float('abc')
        False
    """
    try:
        float(value)
    except ValueError:
        return False
    except TypeError:
        return False
    return True

def is_numeric(value):
    """Checks whether ``value`` is convertible to ``float`` or ``int``.

    Args:
        value: Value to test.

    Returns:
        ``True`` if ``is_float(value)`` or ``is_int(value)``, otherwise
        ``False``.

    Examples:
        >>> is_numeric('42')
        True
        >>> is_numeric('3.14')
        True
        >>> is_numeric('xyz')
        False
    """
    if is_float(value) or is_int(value):
        return True
    return False

def is_none(v):
    """Checks whether ``v`` is ``None`` or a ``pymaybe.Nothing`` instance.

    Args:
        v: Value to inspect.

    Returns:
        ``True`` if ``maybe(v).is_none()``, otherwise ``False``.

    Examples:
        >>> is_none(None)
        True
        >>> is_none(Nothing())
        True
        >>> is_none(0)
        False
    """
    return maybe(v).is_none()
def is_some(v):
    """Checks whether ``v`` is neither ``None`` nor ``pymaybe.Nothing``.

    Also exported under the alias ``is_not_none``.

    Args:
        v: Value to inspect.

    Returns:
        ``True`` if ``maybe(v).is_some()``, otherwise ``False``.

    Examples:
        >>> is_some(0)
        True
        >>> is_some(None)
        False
    """
    return maybe(v).is_some()
is_not_none = is_some

def flatdict(obj: Union[dict, Any], keys=()):
    """Flattens a nested mapping into ``(*key_path, leaf_value)`` tuples.

    Args:
        obj: Mapping (or leaf value) to flatten recursively.
        keys: Accumulated tuple of keys leading to ``obj``. Defaults to ``()``.

    Yields:
        Tuples containing the sequence of nested keys followed by each leaf
        value.

    Examples:
        >>> pipe({'a': {'b': [1, 2, 3]}, 'c': 2}, flatdict, list)
        [('a', 'b', [1, 2, 3]), ('c', 2)]
    """
    if is_dict(obj):
        for k, v in obj.items():
            yield from flatdict(v, keys + (k, ))
    else:
        yield keys + (obj,)

@curry
def as_tuple(func, filter_none: bool = False):
    """Decorator converting a generator function's output into a ``tuple``.

    Args:
        func: Generator (or iterable-returning) function to decorate.
        filter_none: If truthy, filters out falsy items using ``filter(None)``
            before converting to a tuple. Defaults to ``False``.

    Returns:
        A wrapped function returning a ``tuple`` of yielded items.

    Examples:
        >>> @as_tuple
        ... def f():
        ...     yield 1
        ...     yield 2
        >>> f() == (1, 2)
        True
        >>> @as_tuple(filter_none=True)
        ... def g():
        ...     yield 1
        ...     yield []
        ...     yield 2
        ...     yield None
        >>> g() == (1, 2)
        True
    """
    @functools.wraps(func)
    def wrapper(*a, **kw):
        return pipe(
            func(*a, **kw),
            filter(None) if filter_none else noop,
            tuple,
        )
    return wrapper

def as_dict(func):
    """Decorator merging dictionaries yielded by a generator into one ``dict``.

    Falsy values yielded by ``func`` are ignored before merging via ``merge``.

    Args:
        func: Generator function yielding dictionaries (or falsy entries).

    Returns:
        A wrapped function returning a single merged ``dict``.

    Examples:
        >>> @as_dict
        ... def f():
        ...     yield {'a': 1}
        ...     yield {'b': 2}
        >>> f() == {'a': 1, 'b': 2}
        True
    """
    @functools.wraps(func)
    def wrapper(*a, **kw):
        dicts = pipe(
            func(*a, **kw),
            filter(None),
            tuple,
        )
        return merge(dicts)
    return wrapper

# ---------------------------
# String in-line functions
# ---------------------------

streamable = str | bytes | io.IOBase

def to_io(value: streamable):
    """Wraps a string or bytes value in a file-like stream if needed.

    Args:
        value: Existing ``io.IOBase`` stream, ``bytes``, or ``str`` object.

    Returns:
        The original ``io.IOBase`` instance, an ``io.BytesIO`` for ``bytes``,
        or an ``io.StringIO`` for ``str``.

    Raises:
        IOError: If ``value`` is not an ``io.IOBase``, ``bytes``, or ``str``.

    Examples:
        >>> to_io('abc').read()
        'abc'
        >>> to_io(b'abc').read()
        b'abc'
    """
    match value:
        case io_obj if isinstance(io_obj, io.IOBase):
            return io_obj
        case value_b if isinstance(value_b, bytes):
            return io.BytesIO(value_b)
        case value_s if isinstance(value_s, str):
            return io.StringIO(value_s)
        case _:
            raise IOError(
                f'Cannot deal with type {type(value)}'
            )

def help_text(s):
    """Collapses whitespace in ``s`` into single spaces.

    Args:
        s: Input text string.

    Returns:
        Normalized single-line string produced by ``textwrap.shorten``.

    Examples:
        >>> help_text('  hello\\n   world  ')
        'hello world'
    """
    return textwrap.shorten(s, 1e300)

@curry
def wrap_text(width, text, **wrap_kw):
    """Wraps ``text`` to ``width`` characters and joins lines with newlines.

    Args:
        width: Maximum line length passed to ``textwrap.wrap``.
        text: Input string to wrap.
        **wrap_kw: Additional keyword arguments forwarded to ``textwrap.wrap``.

    Returns:
        Wrapped string with lines separated by ``'\\n'``.

    Examples:
        >>> pipe('one two three four', wrap_text(8))
        'one two\\nthree\\nfour'
    """
    return pipe(
        textwrap.wrap(text, width, **wrap_kw),
        '\n'.join,
    )


def strip(chars: Optional[str] = None, value: str = None):
    """Strips leading and trailing characters from a string (pipeline-friendly).

    When ``value`` is supplied, ``value.strip(chars)`` is returned immediately.
    Otherwise, returns a single-argument callable for use inside ``pipe``.

    Args:
        chars: Characters to remove from both ends, or ``None`` to strip
            whitespace. Defaults to ``None``.
        value: Optional string to strip immediately. Defaults to ``None``.

    Returns:
        The stripped string if ``value`` is provided, or a callable that strips
        its single string argument.

    Raises:
        ArgumentError: If the returned callable is invoked with no arguments
            when ``chars`` is ``None``, or with more than one argument.

    Examples:
        >>> strip(None, '  a  ') == 'a'
        True
        >>> pipe('  a  ', strip()) == 'a'
        True
        >>> pipe('---a----', strip('-')) == 'a'
        True
        >>> pipe('---a----', strip(chars='-')) == 'a'
        True
    """
    if value is not None:
        return value.strip(chars)

    def strip_inner(*args):
        nonlocal value, chars
        match args, chars:
            case (), None:
                raise ArgumentError(
                    'Calling strip with neither chars nor value'
                )
            case (value,), None:
                pass
            case (value,), chars:
                pass
            case too_many, chars:
                raise ArgumentError(
                    f'Too many arguments: {len(too_many)} with chars {chars}'
                )
        return value.strip(chars)
    return strip_inner

def split(sep: Optional[str] = None, value: Optional[str] = None,  maxsplit=-1):
    """Splits a string on ``sep`` (pipeline-friendly).

    When ``value`` is supplied, ``value.split(sep, maxsplit)`` is returned
    immediately. Otherwise, returns a single-argument callable for use in
    ``pipe``.

    Args:
        sep: Delimiter string on which to split, or ``None`` to split on
            arbitrary whitespace. Defaults to ``None``.
        value: Optional string to split immediately. Defaults to ``None``.
        maxsplit: Maximum number of splits to perform, or ``-1`` for no limit.
            Defaults to ``-1``.

    Returns:
        A list of substrings if ``value`` is provided, or a callable that
        splits its single string argument.

    Raises:
        ArgumentError: If the returned callable is invoked with no arguments
            when ``sep`` is ``None``, or with more than one argument.

    Examples:
        >>> split(None, 'a b') == ['a', 'b']
        True
        >>> pipe('a b', split()) == ['a', 'b']
        True
        >>> pipe('a,b', split(','))
        ['a', 'b']
    """
    if value is not None:
        return value.split(sep, maxsplit)

    def splitter(*args):
        nonlocal sep, value, maxsplit
        match args, sep:
            case (), None:
                raise ArgumentError(
                    'Calling split with neither sep or value'
                )
            case (value,), None:
                pass
            case (value,), sep:
                pass
            case too_many, sep:
                raise ArgumentError(
                    f'Too many arguments: {len(too_many)} with sep {sep}'
                )

        return value.split(sep, maxsplit)
    return splitter

@curry
def splitlines(value: streamable, keepends=False):
    """Yields lines from a string, bytes object, or file-like stream.

    Converts ``value`` via ``to_io`` and iterates line by line so large streams
    do not need to be materialized at once.

    Args:
        value: Streamable input (``str``, ``bytes``, or ``io.IOBase``).
        keepends: If truthy, retains trailing newline characters on each line;
            otherwise strips a trailing ``'\\n'``. Defaults to ``False``.

    Yields:
        Each line from ``value`` as a ``str`` or ``bytes`` depending on input.

    Examples:
        >>> pipe('a\\nb\\n', splitlines, list)
        ['a', 'b']
        >>> pipe('a\\nb\\n', splitlines(keepends=True), list)
        ['a\\n', 'b\\n']
    """
    for line in to_io(value):
        if keepends:
            yield line
        else:
            if line.endswith('\n'):
                yield line[:-1]
            else:
                yield line

def lower(value: str):
    """Returns ``value`` converted to lowercase.

    Args:
        value: String to convert.

    Returns:
        Lowercased copy of ``value``.

    Examples:
        >>> pipe('Hello', lower)
        'hello'
    """
    return value.lower()

def upper(value: str):
    """Returns ``value`` converted to uppercase.

    Args:
        value: String to convert.

    Returns:
        Uppercased copy of ``value``.

    Examples:
        >>> pipe('Hello', upper)
        'HELLO'
    """
    return value.upper()

@curry
def startswith(prefix: Union[str, bytes], string: Union[str, bytes]):
    """Checks whether ``string`` starts with ``prefix`` (curried).

    Args:
        prefix: Prefix (or tuple of prefixes) to test for.
        string: Target ``str`` or ``bytes`` value.

    Returns:
        ``True`` if ``string.startswith(prefix)``, otherwise ``False``.

    Examples:
        >>> pipe('foobar', startswith('foo'))
        True
        >>> pipe('foobar', startswith('bar'))
        False
    """
    return string.startswith(prefix)

@curry
def endswith(prefix: Union[str, bytes], string: Union[str, bytes]):
    """Checks whether ``string`` ends with ``prefix`` (curried).

    Args:
        prefix: Suffix (or tuple of suffixes) to test for.
        string: Target ``str`` or ``bytes`` value.

    Returns:
        ``True`` if ``string.endswith(prefix)``, otherwise ``False``.

    Examples:
        >>> pipe('foobar', endswith('bar'))
        True
        >>> pipe('foobar', endswith('foo'))
        False
    """
    return string.endswith(prefix)

def do_slice(start: int, stop: int = None, step: int = None):
    """Returns a callable that slices an indexable value.

    Args:
        start: Start index for the slice (or ``None``).
        stop: Stop index for the slice. Defaults to ``None``.
        step: Step stride for the slice. Defaults to ``None``.

    Returns:
        A single-argument callable returning ``value[start:stop:step]``.

    Examples:
        >>> pipe('abcdef', do_slice(1, 4))
        'bcd'
        >>> pipe([0, 1, 2, 3, 4], do_slice(None, None, 2))
        [0, 2, 4]
    """
    def slicer(value: str):
        return value[start:stop:step]
    return slicer

@curry
def replace(old: str, new: str, value: str, count: int = -1):
    """Replaces occurrences of ``old`` with ``new`` in ``value`` (curried).

    Args:
        old: Substring to search for.
        new: Replacement substring.
        value: Target string to transform.
        count: Maximum number of occurrences to replace, or ``-1`` for all.
            Defaults to ``-1``.

    Returns:
        A copy of ``value`` with replacements applied.

    Examples:
        >>> pipe('foo bar foo', replace('foo', 'baz'))
        'baz bar baz'
    """
    return value.replace(old, new, count)

# ---------------------------
# Dictionary in-line functions

def items(d: dict):
    """Returns a view of ``d``'s ``(key, value)`` pairs.

    Args:
        d: Mapping object.

    Returns:
        The result of ``d.items()``.

    Examples:
        >>> pipe({'a': 1, 'b': 2}, items, list)
        [('a', 1), ('b', 2)]
    """
    return d.items()

def values(d: dict):
    """Returns a view of ``d``'s values.

    Args:
        d: Mapping object.

    Returns:
        The result of ``d.values()``.

    Examples:
        >>> pipe({'a': 1, 'b': 2}, values, list)
        [1, 2]
    """
    return d.values()

def keys(d: dict):
    """Returns a view of ``d``'s keys.

    Args:
        d: Mapping object.

    Returns:
        The result of ``d.keys()``.

    Examples:
        >>> pipe({'a': 1, 'b': 2}, keys, list)
        ['a', 'b']
    """
    return d.keys()

# ----------------------------------------------------------------------
#
# Supplemental versions of toolz functions, especially variadic versions.
#
# ----------------------------------------------------------------------

@curry
def vcall(func, value):
    """Calls ``func`` with ``value`` unpacked as positional arguments.

    Args:
        func: Callable receiving unpacked positional arguments.
        value: Iterable of positional arguments passed as ``*value``.

    Returns:
        The return value of ``func(*value)``.

    Examples:
        >>> pipe([1, 2], vcall(lambda a, b: a + b))
        3
    """
    return func(*value)

@curry
def vmap(func, seq):
    """Maps ``func`` variadically over a sequence of argument tuples.

    Each element of ``seq`` is unpacked as ``*item`` when calling ``func``.
    Also exported under the alias ``starmap``.

    Args:
        func: Callable accepting unpacked positional arguments from each item.
        seq: Iterable of argument iterables.

    Returns:
        A map iterator yielding ``func(*item)`` for each item in ``seq``.

    Examples:
        >>> pipe([(2, 1), (2, 2), (2, 3)], vmap(lambda a, b: a ** b), tuple)
        (2, 4, 8)
    """
    return pipe(
        seq,
        map(vcall(func)),
    )

starmap = vmap

@curry
def mapget(key, seq, *, default=None):
    """Maps ``get(key, default=default)`` across a sequence of containers.

    Also exported under the alias ``mget``.

    Args:
        key: Key or index (or sequence of keys/indices, per ``toolz.get``) to
            retrieve from each element.
        seq: Iterable of indexable objects or mappings.
        default: Fallback value if ``key`` is missing. Defaults to ``None``.

    Returns:
        A map iterator yielding extracted values from each item in ``seq``.

    Examples:
        >>> pipe([{'a': 1}, {'a': 2}], mget('a'), sum) == 3
        True
        >>> pipe([{'a': 1}, {}], mapget('a', default=0), list)
        [1, 0]
    """
    return pipe(
        seq,
        map(get(key, default=default)),
    )
mget = mapget

@curry
def vfilter(func, seq):
    """Filters ``seq`` using a variadic predicate ``func(*item)``.

    Args:
        func: Predicate callable receiving each element unpacked as ``*item``.
        seq: Iterable of argument iterables.

    Returns:
        A filter iterator yielding items for which ``func(*item)`` is truthy.

    Examples:
        >>> pipe([(1, 2), (4, 3), (5, 6)], vfilter(lambda a, b: a < b), tuple)
        ((1, 2), (5, 6))
    """
    return pipe(
        seq,
        filter(vcall(func)),
    )

@curry
def vmapcat(func, seq):
    """Variadic ``mapcat``: maps ``func(*item)`` and concatenates results.

    Args:
        func: Callable receiving unpacked positional arguments and returning an
            iterable.
        seq: Iterable of argument iterables.

    Returns:
        An iterator yielding all elements from the concatenated results.

    Examples:
        >>> pipe([(1, 2), (4, 3), (5, 6)], vmapcat(lambda a, b: [a] * b), tuple)
        (1, 1, 4, 4, 4, 5, 5, 5, 5, 5, 5)
    """
    return pipe(
        seq,
        mapcat(vcall(func)),
    )

@curry
def vgroupby(key_func, seq):
    """Groups elements of ``seq`` by a variadic key function.

    Args:
        key_func: Callable receiving each item unpacked as ``*item`` and
            returning its grouping key.
        seq: Iterable of argument iterables to group.

    Returns:
        A dictionary mapping each computed key to a list of matching items.

    Examples:
        >>> pipe([(1, 2, 3), (4, 5, 6)], vgroupby(lambda a, b, c: a + b))
        {3: [(1, 2, 3)], 9: [(4, 5, 6)]}
    """
    return pipe(
        seq,
        groupby(vcall(key_func)),
    )

@curry
def vvalmap(func, d, **kw):
    """Variadic ``valmap`` for dictionaries with iterable values.

    Each value in ``d`` is unpacked as ``*val`` when passed to ``func``.

    Args:
        func: Callable receiving unpacked positional arguments from each value.
        d: Input mapping whose values are iterables.
        **kw: Additional keyword arguments forwarded to ``toolz.valmap`` (such
            as ``factory``).

    Returns:
        A new mapping with the same keys and transformed values.

    Examples:
        >>> pipe({'a': (1, 2), 'b': (3, 4)}, vvalmap(lambda x, y: x + y))
        {'a': 3, 'b': 7}
    """
    return pipe(
        d, valmap(vcall(func), **kw)
    )

@curry
def vitemmap(func, d, **kw):
    """Variadic ``itemmap`` passing ``(key, value)`` as separate arguments.

    Args:
        func: Callable accepting ``(key, value)`` and returning a ``(new_key,
            new_value)`` pair.
        d: Input mapping.
        **kw: Additional keyword arguments forwarded to ``toolz.itemmap``.

    Returns:
        A new mapping constructed from the transformed ``(key, value)`` pairs.

    Examples:
        >>> pipe({'a': 1, 'b': 2}, vitemmap(lambda k, v: (k.upper(), v * 10)))
        {'A': 10, 'B': 20}
    """
    return pipe(
        d, itemmap(vcall(func), **kw)
    )

@curry
def vkeymap(func, d, **kw):
    """Variadic ``keymap`` for dictionaries with iterable keys.

    Each key in ``d`` is unpacked as ``*key`` when passed to ``func``.

    Args:
        func: Callable receiving unpacked positional arguments from each key.
        d: Input mapping whose keys are iterables (for example, tuples).
        **kw: Additional keyword arguments forwarded to ``toolz.keymap``.

    Returns:
        A new mapping with transformed keys and original values.

    Examples:
        >>> pipe({('a', 1): 10}, vkeymap(lambda s, n: f'{s}{n}'))
        {'a1': 10}
    """
    return pipe(
        d, keymap(vcall(func), **kw)
    )

concat_t = compose_left(concat, tuple)
concatv_t = compose_left(concatv, tuple)

def cconcat(start_iterable: Iterable):
    """Returns a callable that concatenates ``start_iterable`` before its input.

    Args:
        start_iterable: Leading iterable placed before ``end_iterable``.

    Returns:
        A callable ``curried_concat(end_iterable)`` returning an iterator over
        ``concat([start_iterable, end_iterable])``.

    Examples:
        >>> pipe([3, 4], cconcat([1, 2]), list)
        [1, 2, 3, 4]
    """
    def curried_concat(end_iterable: Iterable):
        return concat([start_iterable, end_iterable])
    return curried_concat

def cconcatv(start_iterable: Iterable):
    """Returns a callable appending ``end_iterable`` to ``start_iterable``.

    Args:
        start_iterable: Leading iterable placed before ``end_iterable``.

    Returns:
        A callable ``curried_concatv(end_iterable)`` returning
        ``concatv(start_iterable, end_iterable)``.

    Examples:
        >>> pipe([3, 4], cconcatv([1, 2]), list)
        [1, 2, 3, 4]
    """
    def curried_concatv(end_iterable: Iterable):
        return concatv(start_iterable, end_iterable)
    return curried_concatv

@curry
def select(keys, iterable):
    """Yields tuples of selected key/index values from each item in ``iterable``.

    Assumes every key in ``keys`` exists in each element of ``iterable``.

    Args:
        keys: Iterable of keys or indices to extract from each element.
        iterable: Iterable of indexable objects or mappings.

    Yields:
        A tuple ``(item[k] for k in keys)`` for each element in ``iterable``.

    Raises:
        KeyError: If a key in ``keys`` is missing from a mapping element.
        IndexError: If an index in ``keys`` is out of range for a sequence.

    Examples:
        >>> data = [{'a': 1, 'b': 2}, {'a': 3, 'b': 4}]
        >>> pipe(data, select(['a', 'b']), tuple)
        ((1, 2), (3, 4))
    """
    for indexable in iterable:
        yield tuple(indexable[k] for k in keys)

@curry
def find(find_func, iterable, *, default=Nothing()):
    """Returns the first element in ``iterable`` matching ``find_func``.

    Args:
        find_func: Predicate callable applied to each element.
        iterable: Iterable to search.
        default: Value returned if no element matches. Defaults to
            ``Nothing()``.

    Returns:
        The first element for which ``find_func(value)`` is truthy, or
        ``default``.

    Examples:
        >>> pipe([0, 0, 1, -1, -2], find(lambda v: v < 0))
        -1
        >>> pipe([1, 2, 3], find(lambda v: v < 0, default='missing'))
        'missing'
    """
    for value in iterable:
        if find_func(value):
            return value
    return default

@curry
def vfind(find_func, iterable, *, default=Nothing()):
    """Returns the first element matching a variadic predicate ``find_func``.

    Each element in ``iterable`` is unpacked as ``*item`` when calling
    ``find_func``.

    Args:
        find_func: Variadic predicate callable.
        iterable: Iterable of argument iterables to search.
        default: Unused keyword parameter kept for parity with ``find``;
            unmatched searches return ``Nothing()``.

    Returns:
        The first item for which ``find_func(*item)`` is truthy, or
        ``Nothing()``.

    Examples:
        >>> pipe([(0, 0), (0, 1)], vfind(lambda a, b: a < b))
        (0, 1)
    """
    return find(vcall(find_func), iterable)

@curry
def index(find_func, iterable, *, default=Nothing()):
    """Returns the 0-based index of the first element matching ``find_func``.

    Args:
        find_func: Predicate callable applied to each element.
        iterable: Iterable to search.
        default: Value returned if no element matches. Defaults to
            ``Nothing()``.

    Returns:
        The integer index of the first matching element, or ``default``.

    Examples:
        >>> pipe([0, 0, 1, -1, -2], index(lambda v: v < 0))
        3
        >>> pipe([1, 2, 3], index(lambda v: v < 0, default=-1))
        -1
    """
    for i, value in enumerate(iterable):
        if find_func(value):
            return i
    return default

@curry
def vindex(find_func, iterable, *, default=Nothing()):
    """Returns the index of the first element matching variadic ``find_func``.

    Each element in ``iterable`` is unpacked as ``*item`` when calling
    ``find_func``.

    Args:
        find_func: Variadic predicate callable.
        iterable: Iterable of argument iterables to search.
        default: Unused keyword parameter kept for parity with ``index``;
            unmatched searches return ``Nothing()``.

    Returns:
        The integer index of the first matching element, or ``Nothing()``.

    Examples:
        >>> pipe([(0, 0), (0, 1)], vindex(lambda a, b: a < b))
        1
    """
    return index(vcall(find_func), iterable)

@curry
def seti(index, func, iterable):
    """Yields elements of ``iterable`` with element at ``index`` transformed.

    Args:
        index: Zero-based index of the element to transform.
        func: Callable applied to the element at ``index``.
        iterable: Input iterable.

    Yields:
        Original elements from ``iterable``, except the element at ``index``
        which is replaced by ``func(element)``.

    Examples:
        >>> pipe([10, 5, 2], seti(2, lambda v: v**2), list)
        [10, 5, 4]
    """
    for i, v in enumerate(iterable):
        if i == index:
            yield func(v)
        else:
            yield v
seti_t = compose(tuple, seti)

@curry
def vseti(index, func, iterable):
    """Yields ``iterable`` with element at ``index`` transformed variadically.

    The element at ``index`` is unpacked as ``*element`` when calling ``func``.

    Args:
        index: Zero-based index of the element to transform.
        func: Variadic callable applied to the element at ``index``.
        iterable: Input iterable.

    Yields:
        Original elements from ``iterable``, except the element at ``index``
        which is replaced by ``func(*element)``.

    Examples:
        >>> pipe(
        ...     [(10, 1), (5, 2), (2, 3)],
        ...     vseti(2, lambda v, e: v**e),
        ...     list,
        ... )
        [(10, 1), (5, 2), 8]
    """
    return seti(index, vcall(func), iterable)
vseti_t = compose(tuple, vseti)

@curry
def callif(if_func, func, value, *, default=Nothing()):
    """Calls ``func(value)`` if ``if_func(value)`` is truthy, else ``default``.

    Args:
        if_func: Predicate callable evaluated with ``value``.
        func: Callable invoked with ``value`` when ``if_func(value)`` is
            truthy.
        value: Input value passed to ``if_func`` and ``func``.
        default: Fallback value returned when ``if_func(value)`` is falsy.
            Defaults to ``Nothing()``.

    Returns:
        ``func(value)`` if ``if_func(value)`` is truthy, otherwise ``default``.

    Examples:
        >>> str(callif(lambda a: a > 0, lambda a: a * a)(-1))
        'None'
        >>> callif(lambda a: a > 0, lambda a: a * a)(2)
        4
    """
    if if_func(value):
        return func(value)
    return default

@curry
def vcallif(if_func, func, value, *, default=Nothing()):
    """Variadic ``callif`` unpacking ``value`` into ``if_func`` and ``func``.

    Args:
        if_func: Variadic predicate callable receiving ``*value``.
        func: Variadic callable receiving ``*value`` when ``if_func(*value)``
            is truthy.
        value: Iterable of arguments unpacked into ``if_func`` and ``func``.
        default: Fallback value returned when ``if_func(*value)`` is falsy.
            Defaults to ``Nothing()``.

    Returns:
        ``func(*value)`` if ``if_func(*value)`` is truthy, otherwise
        ``default``.

    Examples:
        >>> pipe((-1, 1), vcallif(lambda a, b: a > 0, lambda a, b: b * b))
        None
        >>> pipe((2, 5), vcallif(lambda a, b: a > 0, lambda a, b: b * b))
        25
    """
    return callif(vcall(if_func), vcall(func), value, default=default)

@curry
def vdo(func, value):
    """Runs variadic ``func(*value)`` for side effects and returns ``value``.

    Args:
        func: Side-effect callable receiving ``*value``.
        value: Iterable of arguments unpacked into ``func`` and passed through.

    Returns:
        The ``value`` argument, unchanged.

    Examples:
        >>> seen = []
        >>> pipe((1, 2), vdo(lambda a, b: seen.append(a + b)))
        (1, 2)
        >>> seen
        [3]
    """
    return do(vcall(func), value)

@curry
def do_log(logger, msg: Union[str, Callable], value: Any, **kw):
    """Logs a message for ``value`` via ``logger`` and returns ``value``.

    Acts as a side-effect tap in pipelines. If ``msg`` is callable, it is
    called as ``msg(value)`` to produce the log message.

    Args:
        logger: Logging callable (for example, ``log.info``).
        msg: Log message string, or a callable ``msg(value) -> str``.
        value: Pipeline value to log about and return unchanged.
        **kw: Additional keyword arguments forwarded to ``logger``.

    Returns:
        The ``value`` argument, unchanged.

    Examples:
        >>> msgs = []
        >>> pipe(42, do_log(msgs.append, lambda v: f'got {v}'))
        42
        >>> msgs
        ['got 42']
    """
    if callable(msg):
        msg = msg(value)
    logger(msg, **kw)
    return value
do_info = compose_left(
    lambda logger: do_log(logger.info)
)
do_error = compose_left(
    lambda logger: do_log(logger.error)
)
do_debug = compose_left(
    lambda logger: do_log(logger.debug)
)

@curry
def map_t(func, values):
    """Maps ``func`` over ``values`` and materializes the result as a tuple.

    Args:
        func: Mapping callable applied to each item.
        values: Input iterable.

    Returns:
        A tuple containing ``func(v)`` for each ``v`` in ``values``.

    Examples:
        >>> pipe([1, 2, 3], map_t(lambda x: x + 1))
        (2, 3, 4)
    """
    return pipe(
        values,
        map(func),
        tuple,
    )

reject = functools.wraps(itertools.filterfalse)(curry(itertools.filterfalse))

@curry
def filter_t(func, values):
    """Filters ``values`` with ``func`` and materializes the result as a tuple.

    Args:
        func: Predicate callable (or ``None`` for truthiness filtering).
        values: Input iterable.

    Returns:
        A tuple of elements from ``values`` for which ``func`` is truthy.

    Examples:
        >>> pipe([0, 1, 2, 3], filter_t(lambda x: x % 2 == 1))
        (1, 3)
    """
    return pipe(
        values,
        filter(func),
        tuple,
    )

@curry
def mapdo(do_func, iterable):
    """Eagerly applies ``do_func`` to each item and returns a tuple of items.

    Materializes ``iterable`` into a tuple immediately, invokes ``do_func(v)``
    on every element for side effects, and returns the tuple.

    Args:
        do_func: Side-effect callable invoked on each element.
        iterable: Input iterable.

    Returns:
        A tuple of all elements from ``iterable``.

    Examples:
        >>> l = [0, 1, 2]
        >>> pipe(l, mapdo(print))
        0
        1
        2
        (0, 1, 2)
        >>> l is pipe(l, mapdo(noop))
        False
    """
    values = tuple(iterable)
    for v in values:
        do_func(v)
    return values

@curry
def vmapdo(do_func, iterable):
    """Variadic ``mapdo`` unpacking each element into ``do_func``.

    Args:
        do_func: Side-effect callable receiving ``*item`` for each element.
        iterable: Iterable of argument iterables.

    Returns:
        A tuple of all elements from ``iterable``.

    Examples:
        >>> sums = []
        >>> pipe([(1, 2), (3, 4)], vmapdo(lambda a, b: sums.append(a + b)))
        ((1, 2), (3, 4))
        >>> sums
        [3, 7]
    """
    return mapdo(vcall(do_func), iterable)

@curry
def mapif(func, seq):
    """Conditionally maps ``func`` over ``seq`` if ``func`` is truthy.

    Args:
        func: Callable to apply to each element, or a falsy value (such as
            ``None``) to leave ``seq`` unchanged.
        seq: Input iterable.

    Returns:
        A generator yielding ``func(v)`` for each ``v`` in ``seq`` when
        ``func`` is truthy, otherwise ``seq`` unchanged.

    Examples:
        >>> pipe([1, 2, 3], mapif(lambda x: x * 2), list)
        [2, 4, 6]
        >>> pipe([1, 2, 3], mapif(None))
        [1, 2, 3]
    """
    # return [func(*v) for v in seq]
    if func:
        return (func(v) for v in seq)
    return seq

@curry
def vmapif(func, seq):
    """Conditionally maps variadic ``func`` over ``seq`` if ``func`` is truthy.

    Args:
        func: Variadic callable receiving ``*v`` for each element, or a falsy
            value to leave ``seq`` unchanged.
        seq: Iterable of argument iterables.

    Returns:
        A generator yielding ``func(*v)`` for each ``v`` in ``seq`` when
        ``func`` is truthy, otherwise ``seq`` unchanged.

    Examples:
        >>> pipe([(1, 2), (3, 4)], vmapif(lambda a, b: a + b), list)
        [3, 7]
        >>> pipe([(1, 2)], vmapif(None))
        [(1, 2)]
    """
    # return [func(*v) for v in seq]
    if func:
        return (func(*v) for v in seq)
    return seq

def shuffled(seq):
    """Returns a new list containing the elements of ``seq`` in random order.

    Args:
        seq: Input iterable.

    Returns:
        A randomly shuffled list with the same elements as ``seq``.

    Examples:
        >>> sorted(shuffled([1, 2, 3]))
        [1, 2, 3]
    """
    tup = tuple(seq)
    return random.sample(tup, len(tup))

@curry
def first_true(iterable, *, default=Nothing()):
    """Returns the first truthy element in ``iterable``, or ``default``.

    Args:
        iterable: Iterable to scan.
        default: Fallback value when no element is truthy. Defaults to
            ``Nothing()``.

    Returns:
        The first element ``v`` where ``bool(v)`` is ``True``, or ``default``.

    Examples:
        >>> first_true([0, '', None, 42, 99])
        42
        >>> first_true([0, None], default='none')
        'none'
    """
    for v in iterable:
        if v:
            return v
    return default

get_t = compose_left(get, tuple)

def maybe_pipe(value, *functions, default=Nothing()):
    """Pipes ``value`` through ``functions``, short-circuiting on null/errors.

    Evaluates each function in ``functions`` sequentially. If the initial
    ``value`` or any intermediate result satisfies ``is_none``, or if any step
    raises an ``Exception`` (which is logged via ``log.error``), evaluation
    stops and ``default`` is returned.

    Args:
        value: Initial input value.
        *functions: Callables to apply sequentially to ``value``.
        default: Fallback value returned on ``None``/``Nothing`` or exception.
            Defaults to ``Nothing()``.

    Returns:
        The final transformed value, or ``default`` if short-circuited.

    Examples:
        >>> maybe_pipe(' 42 ', strip(), int, lambda x: x * 2)
        84
        >>> maybe_pipe('not-an-int', int, default=0)
        0
        >>> maybe_pipe(None, int, default='missing')
        'missing'
    """
    if is_none(value):
        return default
    for f in functions:
        try:
            value = f(value)
        except Exception:
            log.error(f'Error in maybe_pipe: \n{traceback.format_exc()}')
            return default
        if is_none(value):
            return default
    return value

@curry
def maybe_max(iterable, *, default=Nothing(), **kw):
    """Returns the maximum item of ``iterable``, or ``default`` if empty.

    Args:
        iterable: Input iterable to inspect.
        default: Fallback value returned when ``max`` raises ``ValueError``.
            Defaults to ``Nothing()``.
        **kw: Additional keyword arguments forwarded to ``max``.

    Returns:
        The maximum value from ``iterable``, or ``default``.

    Examples:
        >>> maybe_max([1, 5, 3])
        5
        >>> maybe_max([], default=0)
        0
    """
    try:
        return max(iterable, **kw)
    except ValueError:
        return default

@curry
def maybe_min(iterable, *, default=Nothing(), **kw):
    """Returns the minimum item of ``iterable``, or ``default`` if empty.

    Args:
        iterable: Input iterable to inspect.
        default: Fallback value returned when ``min`` raises ``ValueError``.
            Defaults to ``Nothing()``.
        **kw: Additional keyword arguments forwarded to ``min``.

    Returns:
        The minimum value from ``iterable``, or ``default``.

    Examples:
        >>> maybe_min([1, 5, 3])
        1
        >>> maybe_min([], default=0)
        0
    """
    try:
        return min(iterable, **kw)
    except ValueError:
        return default

@curry
def maybe_mean(iterable, *, default=Nothing(), **kw):
    """Returns the arithmetic mean of ``iterable``, or ``default`` on error.

    Args:
        iterable: Iterable of numeric values.
        default: Fallback value returned when ``statistics.mean`` raises
            ``StatisticsError``. Defaults to ``Nothing()``.
        **kw: Additional keyword arguments forwarded to ``statistics.mean``.

    Returns:
        The arithmetic mean of ``iterable``, or ``default``.

    Examples:
        >>> maybe_mean([1, 2, 3])
        2
        >>> maybe_mean([], default=0)
        0
    """
    try:
        return statistics.mean(iterable, **kw)
    except statistics.StatisticsError:
        return default

@curry
def maybe_median(iterable, *, default=Nothing(), **kw):
    """Returns the median of ``iterable``, or ``default`` on error.

    Args:
        iterable: Iterable of numeric values.
        default: Fallback value returned when ``statistics.median`` raises
            ``StatisticsError``. Defaults to ``Nothing()``.
        **kw: Additional keyword arguments forwarded to ``statistics.median``.

    Returns:
        The median of ``iterable``, or ``default``.

    Examples:
        >>> maybe_median([1, 3, 2])
        2
        >>> maybe_median([], default=0)
        0
    """
    try:
        return statistics.median(iterable, **kw)
    except statistics.StatisticsError:
        return default

@curry
def maybe_mode(iterable, *, default=Nothing(), **kw):
    """Returns the mode of ``iterable``, or ``default`` on error.

    Args:
        iterable: Iterable of values.
        default: Fallback value returned when ``statistics.mode`` raises
            ``StatisticsError``. Defaults to ``Nothing()``.
        **kw: Additional keyword arguments forwarded to ``statistics.mode``.

    Returns:
        The most common data point from ``iterable``, or ``default``.

    Examples:
        >>> maybe_mode([1, 2, 2, 3])
        2
        >>> maybe_mode([], default=None) is None
        True
    """
    try:
        return statistics.mode(iterable, **kw)
    except statistics.StatisticsError:
        return default

@curry
def short_circuit(function, value, *, default=Nothing()):
    """Returns ``value`` if ``function(value)`` is truthy, else ``default``.

    Useful inside ``maybe_pipe`` to halt execution when a predicate fails
    (since ``maybe_pipe`` only stops on ``None``/``Nothing`` rather than
    arbitrary falsy values).

    Args:
        function: Predicate callable evaluated with ``value``.
        value: Input value to validate and pass through.
        default: Fallback value returned when ``function(value)`` is falsy.
            Defaults to ``Nothing()``.

    Returns:
        ``value`` if ``function(value)`` is truthy, otherwise ``default``.

    Examples:
        >>> maybe_pipe(5, short_circuit(lambda x: x > 0), lambda x: x * 2)
        10
        >>> maybe_pipe(-1, short_circuit(lambda x: x > 0), default=0)
        0
    """
    if not function(value):
        return default
    return value

def sc_juxt(*funcs, default=Nothing()):
    """Creates a short-circuiting juxtaposition of callables.

    Calls each function in ``funcs`` in order with the same arguments and
    yields its output (or ``default`` if the output is falsy). Once any
    function returns a falsy value, ``default`` is also yielded before
    evaluating each remaining function.

    Args:
        *funcs: Callables to evaluate sequentially.
        default: Fallback value yielded for falsy outputs (and emitted before
            subsequent functions after short-circuiting). Defaults to
            ``Nothing()``.

    Returns:
        A generator function ``caller(*a, **kw)`` yielding outputs from
        ``funcs``.

    Examples:
        >>> fn = sc_juxt(lambda x: x + 1, lambda x: x > 5, lambda x: x * 10)
        >>> list(fn(2))
        [3, None, None, 20]
        >>> list(fn(6))
        [7, True, 60]
    """
    def caller(*a, **kw):
        sc = False
        for f in funcs:
            if sc:
                yield default
            output = f(*a, **kw)
            if not output:
                sc = True
                yield default
            else:
                yield output
    caller.__doc__ = help_text(f'''
    Juxtaposition of {pipe(funcs, map(deref('__name__')), ', '.join)}.
    Will short-circuit on the first falsy return value and return Nothing
    thereafter.
    ''')
    return caller

@curry
def maybe_first(iterable, *, default=Nothing()):
    """Returns the first element of ``iterable``, or ``default`` if empty.

    Args:
        iterable: Input iterable.
        default: Fallback value when ``iterable`` has no elements. Defaults to
            ``Nothing()``.

    Returns:
        The first element of ``iterable``, or ``default``.

    Examples:
        >>> maybe_first([10, 20])
        10
        >>> maybe_first([], default='empty')
        'empty'
    """
    try:
        return first(iterable)
    except StopIteration:
        pass
    return default

@curry
def maybe_second(iterable, *, default=Nothing()):
    """Returns the second element of ``iterable``, or ``default`` if absent.

    Args:
        iterable: Input iterable.
        default: Fallback value when ``iterable`` has fewer than two elements.
            Defaults to ``Nothing()``.

    Returns:
        The second element of ``iterable``, or ``default``.

    Examples:
        >>> maybe_second([10, 20, 30])
        20
        >>> maybe_second([10], default='missing')
        'missing'
    """
    try:
        return second(iterable)
    except StopIteration:
        pass
    return default

@curry
def maybe_last(iterable, *, default=Nothing()):
    """Returns the last element of ``iterable``, or ``default`` if stopped.

    Delegates to ``toolz.last`` and returns ``default`` if ``StopIteration``
    is raised. (Note: ``toolz.last`` raises ``IndexError`` on empty iterables.)

    Args:
        iterable: Input iterable.
        default: Fallback value returned if ``StopIteration`` is raised.
            Defaults to ``Nothing()``.

    Returns:
        The last element of ``iterable``, or ``default`` on ``StopIteration``.

    Examples:
        >>> maybe_last([10, 20, 30])
        30
        >>> maybe_last((x for x in [1, 2]), default='empty')
        2
    """
    try:
        return last(iterable)
    except StopIteration:
        pass
    return default

# ----------------------------------------------------------------------
#
# Builtin function/object supplements
#
# ----------------------------------------------------------------------

@curry
def cprint(value_func=noop, **print_kw):
    """Returns a configured printing callable for use in pipelines.

    Applies ``value_func`` to the received value and calls ``print`` with
    ``print_kw`` merged with any per-call keyword arguments.

    Args:
        value_func: Formatting callable applied to the printed value. Defaults
            to ``noop``.
        **print_kw: Default keyword arguments forwarded to ``print``.

    Returns:
        A callable ``do_print(value, **kw)`` that prints ``value_func(value)``
        and returns ``None``.

    Examples:
        >>> printer = cprint(lambda x: f'val={x}', end='!')
        >>> printer(5)
        val=5!
    """
    def do_print(value, **kw):
        return print(value_func(value), **merge(print_kw, kw))
    return do_print

@curry
def max(iterable, **kw):
    """Curried wrapper around ``builtins.max``.

    Args:
        iterable: Iterable of comparable values.
        **kw: Keyword arguments forwarded to ``builtins.max`` (such as ``key``
            or ``default``).

    Returns:
        The largest item in ``iterable``.

    Examples:
        >>> pipe([5, 2, 1, 10, -1], max())
        10
        >>> pipe([5, 2, 1, 10, -1], max(key=lambda v: 1 / v))
        1
    """
    return builtins.max(iterable, **kw)

@curry
def min(iterable, **kw):
    """Curried wrapper around ``builtins.min``.

    Args:
        iterable: Iterable of comparable values.
        **kw: Keyword arguments forwarded to ``builtins.min`` (such as ``key``
            or ``default``).

    Returns:
        The smallest item in ``iterable``.

    Examples:
        >>> pipe([5, 2, 1, 10, 4], min())
        1
        >>> pipe([5, 2, 1, 10, 4], min(key=lambda v: 1 / v))
        10
    """
    return builtins.min(iterable, **kw)

@curry
@functools.wraps(builtins.sorted)
def sorted(iterable, **kw):
    """Curried wrapper around ``builtins.sorted``.

    Args:
        iterable: Iterable to sort.
        **kw: Keyword arguments forwarded to ``builtins.sorted`` (such as
            ``key`` or ``reverse``).

    Returns:
        A new sorted list containing all items from ``iterable``.

    Examples:
        >>> pipe([5, 2, 6], sorted)
        [2, 5, 6]
    """
    return builtins.sorted(iterable, **kw)

@curry
def sort_by(func, iterable, **kw):
    """Sorts ``iterable`` using ``func`` (or key/index) as the sort key.

    If ``func`` is a ``str`` or ``int``, it is converted to ``get(func)`` so
    dictionaries or sequences can be sorted by key or index directly.

    Args:
        func: Sort key callable, or a ``str``/``int`` key passed to ``get``.
        iterable: Iterable of items to sort.
        **kw: Additional keyword arguments forwarded to ``builtins.sorted``.

    Returns:
        A new sorted list of items from ``iterable``.

    Examples:
        >>> pipe([{'a': 1}, {'a': 8}, {'a': 2}], sort_by(get('a')))
        [{'a': 1}, {'a': 2}, {'a': 8}]
        >>> pipe([{'a': 3}, {'a': 1}], sort_by('a'))
        [{'a': 1}, {'a': 3}]
    """
    if is_str(func) or is_int(func):
        func = get(func)

    return builtins.sorted(iterable, key=func, **kw)

def cat_to_set(iterable):
    """Concatenates an iterable of iterables into a single ``set``.

    Args:
        iterable: Iterable whose elements are iterables of hashable items.

    Returns:
        A ``set`` containing the union of all inner iterables.

    Examples:
        >>> the_set = pipe([(1, 2), (3, 2), (2, 8)], cat_to_set)
        >>> the_set == {1, 2, 3, 8}
        True
    """
    result = set()
    for iterable_value in iterable:
        result.update(iterable_value)
    return result

@curry
def map_to_set(func: Callable[[Any], Hashable], iterable):
    """Maps ``func`` over ``iterable`` and collects the results into a ``set``.

    Args:
        func: Callable returning a hashable value for each element.
        iterable: Input iterable.

    Returns:
        A ``set`` of ``func(value)`` results across ``iterable``.

    Examples:
        >>> the_set = pipe([(1, 2), (3, 2), (2, 8)], map_to_set(lambda v: v[0]))
        >>> the_set == {1, 2, 3}
        True
    """
    result = set()
    for value in iterable:
        result.add(func(value))
    return result

def most_common(obj: Union[Counter, Iterable[Hashable]]):
    """Returns elements and counts ordered from most common to least common.

    If ``obj`` is already a ``collections.Counter``, calls ``obj.most_common()``
    directly; otherwise counts items with ``Counter(obj)`` first.

    Args:
        obj: A ``Counter`` instance or an iterable of hashable elements.

    Returns:
        A list of ``(element, count)`` pairs ordered by decreasing frequency.

    Examples:
        >>> most_common(['a', 'b', 'a', 'c', 'a', 'b'])
        [('a', 3), ('b', 2), ('c', 1)]
    """
    match obj:
        case counter if isinstance(counter, Counter):
            return counter.most_common()
        case iterable:
            return pipe(
                iterable,
                Counter,
                lambda c: c.most_common(),
            )
