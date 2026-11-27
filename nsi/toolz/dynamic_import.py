'''Dynamic import functions
'''
from pathlib import Path
import typing as T
import importlib

from .common import (
    pipe, vcall, map, filter, do,
)
from .filesystem import ensure_paths, walk
from .. import logging

log = logging.new_log(__name__)

__all__ = [
    # dynamic_import
    'function_from_path', 'load_module_directory',
]

def function_from_path(func_path: str):
    """Imports a module by dotted path and retrieves a named attribute.

    Splits ``func_path`` at the final ``'.'`` into ``(module_path, name)``,
    imports the module via ``importlib.import_module``, and returns
    ``(name, getattr(mod, name))`` or ``(name, None)`` if absent.

    Args:
        func_path: Dotted import path (for example,
            ``'nsi.toolz.common.noop'``).

    Returns:
        A 2-tuple ``(attr_name, obj)`` where ``obj`` is the resolved object
        or ``None`` if the module has no such attribute.

    Examples:
        >>> function_from_path('math.sqrt')[0]
        'sqrt'
        >>> function_from_path('math.sqrt')[1](9)
        3.0
        >>> function_from_path('math.nonexistent')
        ('nonexistent', None)
    """
    return pipe(
        func_path,
        lambda path: path.rsplit('.', 1),
        vcall(lambda mod_path, func_name: (
            importlib.import_module(mod_path), func_name
        )),
        vcall(lambda mod, name: (
            (name, getattr(mod, name))
            if hasattr(mod, name) else
            (name, None)
        )),
    )

@ensure_paths
def load_module_directory(path: Path):
    """Imports and reloads all Python modules found under ``path``.

    Walks ``path`` for ``.py`` files, resolves module names relative to the
    current working directory, sorts them, and imports/reloads each module.

    Args:
        path: Directory path containing Python modules inside the current
            working directory tree.

    Returns:
        A tuple of the imported and reloaded module objects.

    Examples:
        >>> mods = load_module_directory('nsi/toolz/dynamic_import.py')
        >>> len(mods) == 0  # ``walk`` expects a directory
        True
        >>> any(  # doctest: +SKIP
        ...     m.__name__ == 'nsi.toolz.time'
        ...     for m in load_module_directory('nsi/toolz')
        ... )
        True
    """
    current = Path('.').resolve()
    modules = pipe(
        path,
        walk,
        filter(lambda p: p.suffix == '.py'),
        map(lambda p: p.relative_to(current)),
        map(lambda p: p.parent / p.stem),
        map(str),
        map(lambda s: s.replace('/', '.')),
        sorted,
        map(importlib.import_module),
        map(importlib.reload),
        tuple,
    )
    log.info(
        f'Imported {len(modules)} modules from {path}'
    )
    return tuple(modules)
