import inspect

from .common import pipe

__all__ = [
    # functions
    'arg_intersection', 'is_arg_superset', 'positional_args',
    'positional_only_args',
]

def arg_intersection(func, kw):
    """Filters ``kw`` to keyword arguments accepted by ``func``.

    If ``func`` accepts ``**kwargs`` (``VAR_KEYWORD``), returns ``kw``
    unchanged; otherwise returns a dictionary containing only keys present in
    ``func``'s parameter names.

    Args:
        func: Callable whose signature is inspected.
        kw: Mapping of candidate keyword arguments.

    Returns:
        ``kw`` unchanged if ``func`` accepts ``**kwargs``, otherwise a new
        ``dict`` containing the intersection of ``kw`` keys and ``func``'s
        parameters.

    Examples:
        >>> def f(a, b=1):
        ...     return a + b
        >>> arg_intersection(f, {'a': 2, 'c': 3})
        {'a': 2}
    """
    params = inspect.signature(func).parameters
    if any(p.kind == p.VAR_KEYWORD for p in params.values()):
        return kw
    else:
        return {k: kw[k] for k in set(params) & set(kw)}

def positional_args(func):
    """Returns names of required positional-capable parameters of ``func``.

    Collects parameters without default values that are not ``*args``,
    ``**kwargs``, or keyword-only. Also exported under the alias
    ``positional_only_args``.

    Note:
        Currently raises ``TypeError`` at runtime because ``filter`` and
        ``map`` are not imported from ``.common`` in this module.

    Args:
        func: Callable whose signature is inspected.

    Returns:
        A tuple of required positional parameter name strings in declaration
        order.

    Examples:
        >>> def f(a, b, c=3, *, d=4):
        ...     pass
        >>> positional_args(f)  # doctest: +SKIP
        ('a', 'b')
    """
    return pipe(
        inspect.signature(func).parameters.values(),
        filter(
            lambda p: p.kind not in {p.VAR_KEYWORD,
                                     p.KEYWORD_ONLY,
                                     p.VAR_POSITIONAL}
        ),
        filter(lambda p: p.default == p.empty),
        map(lambda p: p.name),
        tuple,
    )
# This might need to change in Python 3.8 with actual pos-only args
positional_only_args = positional_args

def is_arg_superset(kwargs, func):
    """Checks whether ``kwargs`` supplies all required positional args of ``func``.

    Note:
        Delegates to ``positional_only_args``, which currently raises
        ``TypeError`` because ``filter``/``map`` are not imported from
        ``.common``.

    Args:
        kwargs: Mapping (or iterable of parameter names) to check.
        func: Target callable whose required positional arguments are tested.

    Returns:
        ``True`` if ``set(kwargs)`` is a superset of
        ``positional_only_args(func)``, otherwise ``False``.

    Examples:
        >>> def f(a, b, c=3):
        ...     pass
        >>> is_arg_superset({'a': 1, 'b': 2}, f)  # doctest: +SKIP
        True
        >>> is_arg_superset({'a': 1}, f)  # doctest: +SKIP
        False
    """
    return pipe(
        func,
        positional_only_args,
        set(kwargs).issuperset,
    )

