from collections import abc
from typing import Union, Sequence, Iterable, Callable, Any

import re as _re
import regex as re
import pymaybe
from toolz.functoolz import complement

from .common import *

log = new_log(__name__)

__all__ = [
    # regex
    'Regex', 'bakedict', 
    'grep', 'grep_t', 'grepitems', 'grepv', 'grepv_t', 
    'igrep', 'grept', 'igrept', 'igrepv', 'igrepvt', 
    'grepvitems', 'groupdict', 'groupdicts',
    'groupdicts_from_regexes', 'match_d', 're_search', 'regex_transform', 
    'to_regex', 'vbakedict', 'finditer', 'finditerd', 'finditerd_t',
]

# ----------------------------------------------------------------------
#
# Regular expression functions
#
# ----------------------------------------------------------------------

Regex = Union[str, _re.Pattern, re.Pattern]

def is_regex(obj: Regex):
    return isinstance(obj, (_re.Pattern, re.Pattern))

def to_regex(obj: Regex, flags=0):
    """Compiles ``obj`` into a regex pattern if it is not already compiled.

    Args:
        obj: Regex pattern string or already-compiled ``re.Pattern`` /
            ``regex.Pattern``.
        flags: Regex flags passed to ``regex.compile`` when ``obj`` is not
            already a compiled pattern. Defaults to 0.

    Returns:
        A compiled ``Pattern`` instance.

    Examples:
        >>> pat = to_regex(r'^abc$', flags=re.I)
        >>> bool(pat.match('ABC'))
        True
    """
    match obj:
        case regex if is_regex(regex):
            return regex
    return re.compile(obj, flags)

@curry
def re_search(regex: Regex, value: str, flags=0) -> pymaybe.Maybe:
    """Searches ``value`` with ``regex`` and wraps the result in ``Maybe``.

    Args:
        regex: Pattern string or compiled regex passed to ``to_regex``.
        value: Target string to search.
        flags: Regex compilation flags used if ``regex`` is a string. Defaults
            to 0.

    Returns:
        ``pymaybe.Something(match)`` if ``regex.search(value)`` matches, or
        ``pymaybe.Nothing()`` otherwise.

    Examples:
        >>> pipe(
        ...     'hello world',
        ...     re_search(r'h(?P<a>.*?) w(?P<b>.*)'),
        ...     lambda m: (type(m), m.groupdict()),
        ... ) == (pymaybe.Something, {'a': 'ello', 'b': 'orld'})
        True
        >>> pipe(
        ...     'HELLO WORLD',
        ...     re_search(r'h(?P<a>.*?) w(?P<b>.*)'),
        ...     lambda m: (type(m), m.groupdict()),
        ... ) == (pymaybe.Nothing, pymaybe.Nothing())
        True
        >>> pipe(
        ...     'HELLO WORLD',
        ...     re_search(r'h(?P<a>.*?) w(?P<b>.*)', flags=re.I),
        ...     lambda m: (type(m), m.groupdict()),
        ... ) == (pymaybe.Something, {'a': 'ELLO', 'b': 'ORLD'})
        True
    """

    regex = to_regex(regex, flags)
    return pymaybe.maybe(regex.search(value))
    # regex = to_regex(regex, flags)
    # def searcher(string):
    #     return pymaybe.maybe(regex.search(string))
    # return searcher

@curry
def groupdict(regex: Regex, value: str, flags=0, keep_match=False) -> dict:
    """Returns named capture groups from searching ``value`` with ``regex``.

    Returns an empty dictionary when ``regex`` does not match ``value``.

    Args:
        regex: Pattern string or compiled regex with named capture groups.
        value: Target string to search.
        flags: Regex flags passed to ``re_search``. Defaults to 0.
        keep_match: If ``True`` and a match is found, stores the ``Maybe``
            match object under ``'__match__'``. Defaults to ``False``.

    Returns:
        Dictionary of captured named groups (empty if no match).

    Examples:
        >>> pipe(
        ...     'hello world',
        ...     groupdict(r'h(?P<a>.*?) w(?P<b>.*)'),
        ... ) == {'a': 'ello', 'b': 'orld'}
        True
        >>> out = pipe(
        ...     'hello world',
        ...     groupdict(r'h(?P<a>.*?) w(?P<b>.*)', keep_match=True),
        ... )
        >>> out['__match__'].groups() == ('ello', 'orld')
        True
    """
    return pipe(
        value,
        re_search(regex, flags=flags),
        lambda m: merge(
            m.groupdict().or_else({}),
            {'__match__': m} if (keep_match and m.or_else(False)) else {},
        ),
    )
    # def groupdicter(string: str):
    #     return pipe(
    #         string,
    #         re_search(regex, flags),
    #         lambda m: merge(
    #             m.groupdict().or_else({}),
    #             {'__match__': m} if (keep_match and m) else {},
    #         ),
    #     )
    # return groupdicter

@curry
def groupdicts(regex: Regex, iterable, keep_match=False, flags=0):
    """Maps ``groupdict`` across ``iterable`` and filters out empty matches.

    Args:
        regex: Pattern string or compiled regex with named capture groups.
        iterable: Iterable of strings to search.
        keep_match: Whether to retain ``'__match__'`` in each non-empty result.
            Defaults to ``False``.
        flags: Regex flags applied when compiling ``regex``. Defaults to 0.

    Returns:
        An iterator yielding non-empty capture dictionaries.

    Examples:
        >>> pipe(
        ...     ['hello world', 'jfghfjhgjf', 'hQWER wZXCV'],
        ...     groupdicts(r'h(?P<a>.*?) w(?P<b>.*)'),
        ...     tuple,
        ... ) == ({'a': 'ello', 'b': 'orld'}, {'a': 'QWER', 'b': 'ZXCV'})
        True
    """
    regex = to_regex(regex, flags=flags)
    return pipe(
        iterable,
        map(groupdict(regex, keep_match=keep_match)),
        filter(None),
    )

@curry
def groupdicts_from_regexes(regexes: Sequence[re.Pattern],
                            iterable: Iterable[str], *, 
                            keep_match=False, flags=0):
    r"""Applies multiple regexes to each string in ``iterable``, merging groups.

    For each item in ``iterable``, runs every pattern in ``regexes`` via
    ``groupdict`` and merges their capture dictionaries, filtering out empty
    results.

    Args:
        regexes: Sequence of regex patterns (strings or compiled patterns).
        iterable: Iterable of strings to search.
        keep_match: Whether to retain ``'__match__'`` in matched groupdicts.
            Defaults to ``False``.
        flags: Regex flags applied when compiling string patterns. Defaults to
            0.

    Returns:
        An iterator yielding non-empty merged group dictionaries.

    Examples:
        >>> pats = [r'a=(?P<a>\d+)', r'b=(?P<b>\w+)']
        >>> pipe(['a=1 b=hi', 'none'], groupdicts_from_regexes(pats), list)
        [{'a': '1', 'b': 'hi'}]
    """
    regexer = compose_left(
        juxt(*[
            groupdict(r, keep_match=keep_match, flags=flags)
            for r in regexes
        ]),
        merge,
    )
    return pipe(
        iterable,
        map(regexer),
        filter(None),
    )

# ---------------------------
#
# Searching
#
# ---------------------------

_get = get
@curry
def grep(raw_regex: Regex, iterable: Iterable[Union[str, Sequence, dict]],
         exclude: bool = False, get: Union[Callable, Any] = None, 
         to_tuple: bool = False, *, flags=0):
    """Filters ``iterable`` by regex match (curried).

    Preset variants are also exported: ``igrep``, ``igrept``, ``grep_t``,
    ``grept``, ``grepv``, ``igrepv``, ``grepv_t``, ``grepvt``, and
    ``igrepvt``.

    Args:
        raw_regex: Pattern string or compiled regex.
        iterable: Iterable of strings or indexable items to filter.
        exclude: If ``True``, keeps items that do not match ``raw_regex``.
            Defaults to ``False``.
        get: Optional accessor callable, key, or index used to extract the
            string to match from each element. Defaults to ``None``.
        to_tuple: If ``True``, returns a ``tuple`` instead of a filter
            iterator. Defaults to ``False``.
        flags: Regex flags applied if ``raw_regex`` is a string. Defaults to 0.

    Returns:
        A filter iterator (or ``tuple`` when ``to_tuple=True``) of matching
        (or non-matching when ``exclude=True``) elements.

    Examples:
        >>> pipe(['abc', 'aec', 'qwer'], grep(r'^a.c$'), tuple)
        ('abc', 'aec')
        >>> pipe(['abc', 'aec', 'qwer'], grep(r'^a.c$', exclude=True), tuple)
        ('qwer',)
        >>> pipe(['abc', 'aec', 'qwer'], grep(r'^a.c$', to_tuple=True))
        ('abc', 'aec')
        >>> pipe(
        ...     [{'a': 'abc', 'b': 1}, {'a': 'aec'}, {'a': 'qwer'}],
        ...     grep(r'^a.c$', get='a'),
        ...     tuple,
        ... )
        ({'a': 'abc', 'b': 1}, {'a': 'aec'})
    """
    # regex = to_regex(raw_regex, **re_kw)
    # if isinstance(raw_regex, _re.Pattern):
    #     regex = raw_regex
    # else:
    #     regex = re.compile(raw_regex, **re_kw)
    if not callable(get):
        get = _get(get) if get else noop
    search = compose_left(
        get,
        to_regex(raw_regex, flags).search,
        # re_search(raw_regex, **re_kw),
        # regex.search,
        complement(bool) if exclude else bool,
    )
    return pipe(
        iterable,
        filter(search),
        tuple if to_tuple else noop,
    )
igrep = grep(flags=re.I)
igrept = igrep(to_tuple=True)

grep_t = grep(to_tuple=True)
grept = grep_t

grepv = grep(exclude=True)
igrepv = grepv(flags=re.I)
grepv_t = grep(exclude=True, to_tuple=True)
grepvt = grepv_t
igrepvt = grepvt(flags=re.I)

@curry
def grepitems(raw_regex, iterable, **kw):
    """Filters ``iterable`` of string sequences where any item matches regex.

    Args:
        raw_regex: Pattern string passed to ``regex.compile``.
        iterable: Iterable of string sequences/iterables.
        **kw: Additional keyword arguments forwarded to ``regex.compile``.

    Returns:
        A ``tuple`` of sequences from ``iterable`` containing at least one
        matching string.

    Examples:
        >>> pipe([('foo', 'bar'), ('baz', 'qux')], grepitems(r'bar'))
        (('foo', 'bar'),)
    """
    regex = re.compile(raw_regex, **kw)
    return pipe(
        iterable,
        filter(lambda items: any(regex.search(s) for s in items)),
        tuple,
    )

@curry
def grepvitems(raw_regex, iterable, **kw):
    """Filters ``iterable`` of string sequences where no item matches regex.

    Args:
        raw_regex: Pattern string passed to ``regex.compile``.
        iterable: Iterable of string sequences/iterables.
        **kw: Additional keyword arguments forwarded to ``regex.compile``.

    Returns:
        A ``tuple`` of sequences from ``iterable`` having no string matching
        ``raw_regex``.

    Examples:
        >>> pipe([('foo', 'bar'), ('baz', 'qux')], grepvitems(r'bar'))
        (('baz', 'qux'),)
    """
    regex = re.compile(raw_regex, **kw)
    return pipe(
        iterable,
        filter(lambda items: not any(regex.search(s) for s in items)),
        tuple,
    )

@curry
def match_d(match: dict, d: dict, *, default=pymaybe.Nothing()):
    """Matches regexes in ``match`` against corresponding keys in ``d``.

    Checks that ``d`` contains every key in ``match`` and that each
    ``match[k]`` matches ``d[k]`` via ``regex.search``. If all succeed,
    returns the merged ``groupdict()`` results; otherwise returns ``default``.

    Args:
        match: Mapping of keys in ``d`` to regex patterns containing named
            capture groups.
        d: Input mapping whose string values are searched.
        default: Fallback value returned if keys are missing or any regex fails
            to match. Defaults to ``pymaybe.Nothing()``.

    Returns:
        A merged ``dict`` of named capture groups, or ``default``.

    Examples:
        >>> matched = pipe(
        ...     {'a': 'hello', 'b': 'world'},
        ...     match_d({'a': r'h(?P<v0>.*)', 'b': r'(?P<v1>.*)d'}),
        ... )
        >>> matched == {'v0': 'ello', 'v1': 'worl'}
        True
        >>> matched = pipe(
        ...     {'a': 'hello'},
        ...     match_d({'a': r'h(?P<v0>.*)', 'b': r'w(?P<v1>.*)'}),
        ... )
        >>> matched == pymaybe.Nothing()
        True
        >>> matched = pipe(
        ...     {'a': 'hello', 'b': 'world'},
        ...     match_d({'a': r'x(?P<v0>.*)', 'b': r'y(?P<v1>.*)'}),
        ... )
        >>> matched == pymaybe.Nothing()
        True
    """
    if set(d).issuperset(set(match)):
        if all(re.search(match[k], d[k]) for k in match):
            return merge(*(
                re.search(match[k], d[k]).groupdict()
                for k in match
            ))
    return default

@curry
def bakedict(key_f, value_f, iterable):
    """Groups ``value_f(v)`` into lists keyed by ``key_f(v)`` across items.

    Args:
        key_f: Callable extracting a hashable dictionary key from each item.
        value_f: Callable extracting the appended list value from each item.
        iterable: Input iterable.

    Returns:
        A ``dict`` mapping each key to a ``list`` of extracted values in
        encounter order.

    Examples:
        >>> bakedict(lambda x: x[0], lambda x: x[1], [('a', 1), ('a', 2)])
        {'a': [1, 2]}
    """
    new = {}
    for v in iterable:
        key = key_f(v)
        values = new.setdefault(key, [])
        values.append(value_f(v))
    return new

@curry
def vbakedict(key_f, value_f, iterable):
    """Variadic ``bakedict`` unpacking each item into ``key_f`` and ``value_f``.

    Args:
        key_f: Variadic callable receiving ``*item`` and returning a key.
        value_f: Variadic callable receiving ``*item`` and returning a value.
        iterable: Iterable of argument iterables.

    Returns:
        A ``dict`` mapping each computed key to a ``list`` of computed values.

    Examples:
        >>> vbakedict(lambda k, v: k, lambda k, v: v * 2, [('a', 1), ('a', 2)])
        {'a': [2, 4]}
    """
    return bakedict(vcall(key_f), vcall(value_f), iterable)

@curry
def regex_transform(regexes, text):
    r"""Applies a sequence of ``(pattern, replacement)`` substitutions to text.

    Returns ``text`` unchanged if ``is_str(text)`` is ``False``.

    Args:
        regexes: Sequence of ``(pattern, replacement)`` pairs applied in order.
        text: Input string to transform (non-strings pass through unchanged).

    Returns:
        Transformed string with all substitutions applied, or ``text`` if not
        a string.

    Examples:
        >>> pipe('foo 123', regex_transform([(r'foo', 'bar'), (r'\d+', '#')]))
        'bar #'
    """
    if not is_str(text):
        return text

    regexes = pipe(
        regexes,
        vmap(lambda regex, replace: (re.compile(regex), replace)),
        tuple,
    )
    for regex, replace in regexes:
        text = regex.sub(replace, text)
    return text

@curry
def finditer(regex: str, content: str):
    r"""Runs ``finditer(content)`` with multiline mode (``re.M``) enabled.

    Args:
        regex: Regex pattern string or compiled pattern.
        content: Text content to search.

    Returns:
        An iterator yielding regex ``Match`` objects.

    Examples:
        >>> [m.group(0) for m in finditer(r'^\w+', 'one\ntwo')]
        ['one', 'two']
    """
    return to_regex(regex, re.M).finditer(content)

@curry
def finditerd(regex: str, content: str):
    r"""Yields ``groupdict()`` dicts for every ``finditer`` match in ``content``.

    Args:
        regex: Regex pattern with named capture groups.
        content: Text content to search in multiline mode.

    Returns:
        A ``map`` iterator yielding ``dict`` objects of named captures.

    Examples:
        >>> list(finditerd(r'(?P<k>\w+)=(?P<v>\d+)', 'a=1\nb=2'))
        [{'k': 'a', 'v': '1'}, {'k': 'b', 'v': '2'}]
    """
    return pipe(
        finditer(regex, content), 
        map(lambda m: m.groupdict()),
    )

@curry
def finditerd_t(regex: str, content: str):
    r"""Returns a tuple of ``groupdict()`` dicts from ``finditerd``.

    Args:
        regex: Regex pattern with named capture groups.
        content: Text content to search in multiline mode.

    Returns:
        A ``tuple`` of ``dict`` objects containing named capture groups.

    Examples:
        >>> finditerd_t(r'(?P<k>\w+)=(?P<v>\d+)', 'a=1\nb=2')
        ({'k': 'a', 'v': '1'}, {'k': 'b', 'v': '2'})
    """
    return pipe(
        finditerd(regex, content),
        tuple,
    )
