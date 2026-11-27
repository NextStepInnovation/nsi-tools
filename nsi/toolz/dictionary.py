import json
import hashlib
from typing import (
    Hashable, Iterable, Any, Iterable
)

from .common import (
    pipe, merge, curry, assoc, assoc_in, dissoc, vmap, get,
    to_bytes, is_seq, is_dict, map, filter, noop, concat,
)
from .json import json_dumpb
from .pyrsistent import no_pyrsistent

__all__ = [
    # dictionary
    'cassoc', 'cassoc_in', 'cdissoc', 'cmerge', 'create_key', 
    'dict_hash', 'dict_md5', 'dict_sha1', 'dict_sha256',
    'drop_key', 'drop_keys',
    'merge_keys', 'only_if_key', 'remove_key', 'remove_keys', 'replace_key',
    'set_key', 'switch_keys', 'update_if_key_exists', 'update_key', 'update_key_v',
    'valmaprec',
]

# ----------------------------------------------------------------------
#
# Dictionary functions
#
# ----------------------------------------------------------------------

@curry
def dict_hash(hash_func, d):
    """Computes a deterministic hex digest for a dictionary.

    Converts ``pyrsistent`` structures in ``d`` via ``no_pyrsistent``,
    serializes to sorted JSON bytes via ``json_dumpb(sort_keys=True)``, and
    hashes the resulting bytes with ``hash_func``. Pre-configured aliases
    ``dict_md5``, ``dict_sha1``, and ``dict_sha256`` are also exported.

    Args:
        hash_func: Hash constructor callable (such as ``hashlib.sha1``)
            returning an object with a ``hexdigest()`` method.
        d: Mapping or JSON-serializable object to hash.

    Returns:
        Hexadecimal digest string produced by ``hash_func(...).hexdigest()``.

    Examples:
        >>> import hashlib
        >>> pipe({'a': 1}, dict_hash(hashlib.sha1))
        'e4ad4daad53a2eec0313386ada88211e50d693bd'
        >>> pipe({'b': 2, 'a': 1}, dict_sha256) == pipe(
        ...     {'a': 1, 'b': 2}, dict_sha256
        ... )
        True
    """
    return pipe(
        no_pyrsistent(d),
        json_dumpb(sort_keys=True),
        lambda b: hash_func(b).hexdigest(),
    )
dict_md5 = dict_hash(hashlib.md5)
dict_sha1 = dict_hash(hashlib.sha1)
dict_sha256 = dict_hash(hashlib.sha256)


def cmerge(*dicts, prior: bool=False):
    """Returns a callable that merges ``dicts`` with incoming mappings.

    When ``prior`` is ``False`` (the default), incoming mappings passed to the
    returned callable take precedence over ``dicts``. When ``prior`` is
    ``True``, ``dicts`` override keys from the incoming mappings.

    Args:
        *dicts: One or more mappings to merge with the mappings later passed to
            the returned callable.
        prior: Whether ``dicts`` should override keys in the mappings passed to
            the returned callable. Defaults to ``False``.

    Returns:
        A callable ``do_merge(*more_dicts)`` returning the merged mapping.

    Examples:
        >>> merged = pipe({'a': 1}, cmerge({'a': 5}, {'b': 2}, {'c': 3}))
        >>> merged == {'a': 1, 'b': 2, 'c': 3}
        True
        >>> merged = pipe({'a': 1}, cmerge({'a': 2}, {'c': 3}, prior=True))
        >>> merged == {'a': 2, 'c': 3}
        True
    """
    def do_merge(*more_dicts):
        '''More dots. More dots. No more dots.
        '''
        return merge(*pipe(
            [dicts, more_dicts],
            reversed if prior else noop,
            concat,
        ))
    return do_merge

@curry
def cassoc(key: Hashable, value: Any, d: dict, factory=dict):
    """Returns a copy of ``d`` with ``key`` set to ``value`` (curried).

    Curried wrapper around ``toolz.assoc``. Also exported under the alias
    ``set_key``.

    Args:
        key: Hashable key to insert or update.
        value: Value to associate with ``key``.
        d: Input mapping (not mutated).
        factory: Mapping constructor passed to ``toolz.assoc``. Defaults to
            ``dict``.

    Returns:
        A new mapping with ``key`` mapped to ``value``.

    Examples:
        >>> new = pipe({'b': 2}, cassoc('a', 5))
        >>> new == {'a': 5, 'b': 2}
        True
    """
    return assoc(d, key, value, factory)
set_key = cassoc

@curry
def cassoc_in(keys: Iterable[Hashable], value: Any, d: dict, factory=dict):
    """Returns a copy of ``d`` with nested ``keys`` set to ``value``.

    Curried wrapper around ``toolz.assoc_in``.

    Args:
        keys: Sequence of hashable keys specifying the nested path to update.
        value: Value to associate at the nested key path.
        d: Input mapping (not mutated).
        factory: Mapping constructor passed to ``toolz.assoc_in``. Defaults to
            ``dict``.

    Returns:
        A new mapping with the nested path updated to ``value``.

    Examples:
        >>> purchase = {
        ...     'name': 'Alice',
        ...     'order': {'items': ['Apple', 'Orange'], 'costs': [0.50, 1.25]},
        ...     'credit card': '5555-1234-1234-1234',
        ... }
        >>> new = pipe(purchase, cassoc_in(['order', 'costs'], [0.25, 1.00]))
        >>> new == {
        ...     'credit card': '5555-1234-1234-1234',
        ...     'name': 'Alice',
        ...     'order': {
        ...         'costs': [0.25, 1.00],
        ...         'items': ['Apple', 'Orange'],
        ...     },
        ... }
        True
    """
    return assoc_in(d, keys, value, factory)

@curry
def create_key(key: Hashable, value_function, d):
    """Adds ``key`` to a copy of ``d`` only if ``key`` is not already present.

    Args:
        key: Hashable key to create when missing from ``d``.
        value_function: Callable accepting ``d`` and returning the value to
            assign to ``key``.
        d: Input mapping (not mutated).

    Returns:
        A new mapping with ``key`` set to ``value_function(d)`` if ``key`` was
        absent, or ``d`` unchanged if ``key`` already exists.

    Examples:
        >>> new = pipe({'b': 2}, create_key('a', lambda d: d['b'] + 10))
        >>> new == {'a': 12, 'b': 2}
        True
        >>> new = pipe({'a': 1, 'b': 2}, create_key('a', lambda d: d['b'] + 10))
        >>> new == {'a': 1, 'b': 2}
        True
    """
    if key not in d:
        return assoc(d, key, value_function(d))
    return d

@curry
def update_key(key: Hashable, value_function, d):
    """Sets ``key`` in a copy of ``d`` using ``value_function(d)``.

    Adds ``key`` if it does not already exist.

    Args:
        key: Hashable key to insert or update.
        value_function: Callable accepting ``d`` and returning the new value
            for ``key``.
        d: Input mapping (not mutated).

    Returns:
        A new mapping with ``key`` set to ``value_function(d)``.

    Examples:
        >>> new = pipe({'b': 2}, update_key('a', lambda d: d['b'] + 10))
        >>> new == {'a': 12, 'b': 2}
        True
        >>> new = pipe({'a': 1, 'b': 2}, update_key('a', lambda d: d['b'] + 10))
        >>> new == {'a': 12, 'b': 2}
        True
    """
    if callable(value_function):
        value = value_function(d)
    else:
        value = value_function
        
    return assoc(d, key, value_function(d))

@curry
def update_key_v(key: Hashable, value_function, d, default=None):
    """Sets ``key`` in a copy of ``d`` by transforming its existing value.

    Passes ``d.get(key, default)`` to ``value_function`` and associates the
    returned value with ``key``. Adds ``key`` if not already present.

    Args:
        key: Hashable key to insert or update.
        value_function: Callable accepting the current value of ``key`` (or
            ``default`` if missing) and returning the updated value.
        d: Input mapping (not mutated).
        default: Fallback value passed to ``value_function`` when ``key`` is
            not in ``d``. Defaults to ``None``.

    Returns:
        A new mapping with ``key`` updated to
        ``value_function(d.get(key, default))``.

    Examples:
        >>> new = pipe({'b': 2}, update_key_v('a', lambda v: v + 5, default=0))
        >>> new == {'a': 5, 'b': 2}
        True
        >>> new = pipe({'a': 4}, update_key_v('a', lambda v: v + 5, default=0))
        >>> new == {'a': 9}
        True
    """
    return assoc(d, key, value_function(d.get(key, default)))

@curry
def only_if_key(key, func, d):
    """Applies ``func(d)`` if ``key`` is in ``d``, otherwise returns ``d``.

    Args:
        key: Hashable key to check for membership in ``d``.
        func: Callable receiving ``d`` when ``key in d`` is ``True``.
        d: Input mapping.

    Returns:
        ``func(d)`` if ``key in d``, otherwise ``d`` unchanged.

    Examples:
        >>> pipe({}, only_if_key('a', lambda d: d['a']**2))
        {}
        >>> pipe({'a': 2}, only_if_key('a', lambda d: d['a']**2))
        4
    """
    return func(d) if key in d else d

@curry
def update_if_key_exists(key: Hashable, value_function, d):
    """Updates ``key`` in a copy of ``d`` only if ``key`` already exists.

    Args:
        key: Hashable key to update if present in ``d``.
        value_function: Callable accepting ``d`` and returning the new value
            for ``key``.
        d: Input mapping (not mutated).

    Returns:
        A new mapping with ``key`` set to ``value_function(d)`` if ``key in d``,
        otherwise ``d`` unchanged.

    Examples:
        >>> pipe({}, update_if_key_exists('a', lambda d: d['a'] + 5))
        {}
        >>> pipe({'a': 4}, update_if_key_exists('a', lambda d: d['a'] + 5))
        {'a': 9}
    """
    if key in d:
        return assoc(d, key, value_function(d))
    return d

@curry
def cdissoc(key: Hashable, d):
    """Returns a copy of ``d`` with ``key`` removed if present (curried).

    Curried wrapper around ``toolz.dissoc``. Also exported under the aliases
    ``drop_key`` and ``remove_key``.

    Args:
        key: Hashable key to remove from ``d``.
        d: Input mapping (not mutated).

    Returns:
        A new mapping without ``key``.

    Examples:
        >>> pipe({'b': 2}, drop_key('b'))
        {}
        >>> pipe({'a': 2}, drop_key('b'))
        {'a': 2}
    """
    return dissoc(d, key)
drop_key = cdissoc
remove_key = cdissoc

@curry
def drop_keys(keys: Iterable[Hashable], d):
    """Returns a copy of ``d`` with all ``keys`` removed (curried).

    Curried wrapper around ``toolz.dissoc`` for multiple keys. Also exported
    under the alias ``remove_keys``.

    Args:
        keys: Iterable of hashable keys to remove from ``d``.
        d: Input mapping (not mutated).

    Returns:
        A new mapping with every key in ``keys`` omitted.

    Examples:
        >>> pipe({'a': 1, 'b': 2}, drop_keys(['a', 'b']))
        {}
        >>> pipe({'a': 2, 'b': 2}, drop_keys(['b', 'c']))
        {'a': 2}
    """
    return dissoc(d, *keys)
remove_keys = drop_keys

@curry
def merge_keys(from_: Iterable[Hashable], to: Hashable, value_function, d):
    """Replaces multiple ``from_`` keys with a single ``to`` key in a copy.

    Computes ``value_function(d)`` first, drops all keys in ``from_``, and
    sets ``to`` to the computed value.

    Args:
        from_: Iterable of hashable keys to drop from ``d``.
        to: Destination hashable key receiving the merged value.
        value_function: Callable accepting ``d`` and returning the value for
            ``to``.
        d: Input mapping (not mutated).

    Returns:
        A new mapping with ``from_`` removed and ``to`` set to
        ``value_function(d)``.

    Examples:
        >>> pipe(
        ...     {'a': 1, 'b': 2},
        ...     merge_keys(['a', 'b'], 'c', lambda d: d['a'] + d['b']),
        ... )
        {'c': 3}
    """
    value = value_function(d)
    return pipe(d, drop_keys(from_), set_key(to, value))

@curry
def replace_key(k1, k2, value_function, d):
    """Renames/replaces ``k1`` with ``k2`` in a copy of ``d`` if ``k1`` exists.

    If ``value_function`` is falsy (such as ``None``), copies ``d[k1]`` to
    ``k2``. Otherwise sets ``k2`` to ``value_function(d)``. Leaves ``d``
    unchanged if ``k1`` is not present. Also exported as ``switch_keys``.

    Args:
        k1: Hashable key to drop if present.
        k2: Replacement hashable key.
        value_function: Callable accepting ``d`` and returning the value for
            ``k2``, or ``None`` to reuse ``d[k1]``.
        d: Input mapping (not mutated).

    Returns:
        A new mapping with ``k1`` replaced by ``k2`` if ``k1 in d``, otherwise
        ``d`` unchanged.

    Examples:
        >>> pipe({'a': 1}, replace_key('a', 'c', lambda d: d['a'] + 2))
        {'c': 3}
        >>> pipe({'a': 1}, switch_keys('a', 'c', None))
        {'c': 1}
    """
    if k1 in d:
        return merge_keys([k1], k2, value_function or get(k1), d)
    return d
switch_keys = replace_key
# @curry
# def switch_keys(k1, k2, value_function, d):
#     return pipe(
#         assoc(d, k2, value_function(d)),
#         drop_key(k1)
#     )

@curry
def valmaprec(func, d, **kw):
    """Recursively maps ``func`` over leaf values in mappings and sequences.

    Traverses nested mappings (``is_dict``) and sequences (``is_seq``),
    preserving container types at each level and applying ``func`` to non-
    container leaf values.

    Args:
        func: Callable applied to each leaf value.
        d: Nested mapping, sequence, or leaf value to transform.
        **kw: Additional keyword arguments forwarded through recursive calls.

    Returns:
        Transformed structure with the same nested container types as ``d``.

    Examples:
        >>> pipe({'a': {'b': 2, 'c': [2, 3, 4, 5]}}, valmaprec(lambda i: i**2))
        {'a': {'b': 4, 'c': [4, 9, 16, 25]}}
        >>> pipe([{'a': 2}, (3, 4)], valmaprec(lambda i: i**2))
        [{'a': 4}, (9, 16)]
    """
    if is_dict(d):
        return pipe(
            d.items(),
            vmap(lambda k, v: (k, valmaprec(func, v, **kw))),
            type(d),
        )
    elif is_seq(d):
        return pipe(
            d, map(valmaprec(func, **kw)), type(d),
        )
    else:
        return func(d)

