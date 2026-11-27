import typing as T
import networkx as nx
import functools

from .common import curry, pipe, do

__all__ = [
    # graph
    'bfs_tree', 'from_edgelist', 
    # 'to_graph', 'to_digraph',
]

# ----------------------------------------------------------------------
#
# Graph functions
#
# ----------------------------------------------------------------------

@curry
def from_edgelist(edgelist, factory=None):
    """Builds a NetworkX graph from an iterable of edges (curried).

    Curried wrapper around ``networkx.from_edgelist``.

    Args:
        edgelist: Iterable of ``(u, v)`` or ``(u, v, attr_dict)`` edge tuples.
        factory: Optional NetworkX graph constructor (such as ``nx.DiGraph``)
            passed as ``create_using``. Defaults to ``None``.

    Returns:
        A NetworkX graph populated from ``edgelist``.

    Examples:
        >>> g = pipe([(1, 2), (2, 3)], from_edgelist)
        >>> sorted(g.edges())
        [(1, 2), (2, 3)]
        >>> dg = from_edgelist([(1, 2)], factory=nx.DiGraph)
        >>> dg.is_directed()
        True
    """
    return nx.from_edgelist(edgelist, create_using=factory)

@curry
def bfs_tree(G, source, reverse=False, depth_limit=None):
    """Builds a directed breadth-first search tree from ``source`` (curried).

    Curried wrapper around ``networkx.traversal.bfs_tree``.

    Args:
        G: Input NetworkX graph.
        source: Starting node for breadth-first traversal.
        reverse: If ``True``, traverses ``G`` in reverse direction (for
            directed graphs). Defaults to ``False``.
        depth_limit: Optional maximum traversal depth. Defaults to ``None``.

    Returns:
        A directed ``networkx.DiGraph`` representing the BFS tree rooted at
        ``source``.

    Examples:
        >>> g = from_edgelist([(1, 2), (2, 3), (1, 3)])
        >>> tree = bfs_tree(g, 1, depth_limit=1)
        >>> sorted(tree.edges())
        [(1, 2), (1, 3)]
    """
    return nx.traversal.bfs_tree(
        G, source, reverse=reverse,
        depth_limit=depth_limit
    )

# EdgeList = T.Iterable[
#     T.Tuple[T.Hashable, T.Hashable]
# ]

# def _to_graph(factory_f: T.Callable[[EdgeList], nx.Graph]):
#     def deco(func):
#         @functools.wraps(func)
#         def digraph_maker(*args, **kwargs):
#             return pipe(
#                 func(*args, **kwargs),
#                 tuple,
#                 do(print),
#                 lambda el: nx.from_edgelist(el, factory_f)
#             )
#         return digraph_maker
#     return deco

# to_graph = _to_graph(nx.Graph)
# to_digraph = _to_graph(nx.DiGraph)
