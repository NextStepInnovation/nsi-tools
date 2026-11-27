import csv
import io
from collections import OrderedDict
from typing import Union, Iterable, Sequence
from pathlib import Path

from .common import (
    pipe, curry, concatv, map, filter,
    is_seq, is_dict, new_log, call, cat_to_set,
)

log = new_log(__name__)

__all__ = [
    # csv
    'csv_rows', 'csv_rows_from_content', 'csv_rows_from_fp', 'csv_rows_from_path', 'csv_rows_to_content',
    'csv_rows_to_fp', 'csv_rows_to_path', 
]

# ----------------------------------------------------------------------
#
# CSV functions
#
# ----------------------------------------------------------------------

csv.field_size_limit(2147483647//100)

@curry
def csv_rows_from_path(path: Union[str, Path], *, header=True,
                       columns=None, **kw):
    """Loads CSV rows from a filesystem path.

    Expands ``~`` in ``path``, opens the file for reading, and delegates to
    ``csv_rows_from_fp``. Also exported under the alias ``csv_rows``.

    Args:
        path: Path to the CSV file.
        header: Whether the first row of the file is a header row. Defaults to
            ``True``.
        columns: Optional sequence of column names. When ``header`` is
            ``True``, overrides the parsed header row; when ``header`` is
            ``False`` and ``columns`` is a sequence, rows are yielded as dicts
            keyed by ``columns``. Defaults to ``None``.
        **kw: Additional keyword arguments forwarded to ``csv.reader`` or
            ``csv.DictReader``.

    Returns:
        A generator yielding non-empty parsed rows as ``dict`` (when ``header``
        is ``True`` or ``columns`` is a sequence) or ``list[str]`` otherwise.

    Examples:
        >>> import tempfile
        >>> with tempfile.TemporaryDirectory() as tmpdir:
        ...     p = Path(tmpdir) / 'sample.csv'
        ...     _ = p.write_text('a,b\\n1,2\\n')
        ...     list(csv_rows_from_path(p))
        [{'a': '1', 'b': '2'}]
    """
    return csv_rows_from_fp(
        Path(path).expanduser().open(), header=header,
        columns=columns, **kw
    )
csv_rows = csv_rows_from_path

@curry
def csv_rows_from_content(content: Union[str, bytes], *,
                          header=True, columns=None, **kw):
    r"""Loads CSV rows from an in-memory CSV string.

    Wraps ``content`` in ``io.StringIO`` and delegates to
    ``csv_rows_from_fp``.

    Args:
        content: CSV-formatted string content (must be ``str`` for
            ``io.StringIO``).
        header: Whether the first row of ``content`` is a header row. Defaults
            to ``True``.
        columns: Optional sequence of column names. Overrides the header row
            when ``header`` is ``True``, or enables ``dict`` rows when
            ``header`` is ``False``. Defaults to ``None``.
        **kw: Additional keyword arguments forwarded to ``csv.reader`` or
            ``csv.DictReader``.

    Returns:
        A generator yielding non-empty parsed rows as ``dict`` or
        ``list[str]``.

    Examples:
        >>> pipe(csv_rows_from_content('c1,c2,c3\n1,2,3'), list)
        [{'c1': '1', 'c2': '2', 'c3': '3'}]

        If ``header`` is ``False``, rows are returned as lists:

        >>> pipe(csv_rows_from_content('1,2,3\n4,5,6', header=False), list)
        [['1', '2', '3'], ['4', '5', '6']]

        >>> pipe(csv_rows_from_content(
        ...     '1,2,3', header=False, columns=['c1', 'c2', 'c3']
        ... ), list)
        [{'c1': '1', 'c2': '2', 'c3': '3'}]

        If ``header`` is ``False`` and a header row exists in the data, it is
        yielded as a regular row:

        >>> pipe(csv_rows_from_content('c1,c2,c3\n1,2,3', header=False), list)
        [['c1', 'c2', 'c3'], ['1', '2', '3']]
    """
    return csv_rows_from_fp(
        io.StringIO(content), header=header, columns=columns, **kw
    )

@curry
def csv_rows_from_fp(rfp, *, header=True, columns=None, **reader_kw):
    """Yields non-empty CSV rows from a seekable text file-like object.

    Strips a leading UTF-8 BOM (``'\\ufeff'``) if present, selects either
    ``csv.DictReader`` or ``csv.reader`` based on ``header`` and ``columns``,
    and skips empty rows.

    Args:
        rfp: Seekable text file-like object opened for reading.
        header: Whether the first row is a header row. If truthy, reads the
            first row as default column names unless overridden by ``columns``.
            Defaults to ``True``.
        columns: Optional sequence of field names. When ``header`` is truthy,
            overrides the header row; when ``header`` is falsy and
            ``is_seq(columns)`` is ``True``, produces ``dict`` rows keyed by
            ``columns``. Defaults to ``None``.
        **reader_kw: Additional keyword arguments forwarded to
            ``csv.DictReader`` or ``csv.reader``.

    Yields:
        Each non-empty row as a ``dict`` (when ``header`` is truthy or
        ``columns`` is a sequence) or a ``list[str]``.

    Examples:
        >>> pipe(io.StringIO('\ufeffa,b\\n1,2\\n\\n'), csv_rows_from_fp, list)
        [{'a': '1', 'b': '2'}]
        >>> pipe(io.StringIO('1,2\\n'), csv_rows_from_fp(header=False), list)
        [['1', '2']]
    """
    utf_magic = rfp.read(1)
    if utf_magic != '\ufeff':
        rfp.seek(0)
    if header:
        column_row = next(csv.reader(rfp))
        columns = columns or column_row
        reader = csv.DictReader(rfp, columns, **reader_kw)
    elif is_seq(columns):
        reader = csv.DictReader(rfp, columns, **reader_kw)
    else:
        reader = csv.reader(rfp, **reader_kw)
    for row in pipe(reader, filter(None)):
        yield row
    
@curry
def csv_rows_to_fp(wfp, rows: Iterable[Union[dict, Sequence[str]]], *,
                   header: bool = True,
                   columns: Union[dict, Iterable[str]] = None,
                   **writer_kw):
    r"""Writes CSV rows to a writable text file-like object.

    Supports rows supplied as mappings (``dict``) or indexable sequences
    (for example, ``list`` or ``tuple``), with behavior determined by the
    combination of ``rows`` and ``columns``:

    * ``rows`` of dicts, ``columns`` is ``None``: Exhausts ``rows`` into a
      tuple to collect and sort all dictionary keys as columns.
    * ``rows`` of dicts, ``columns`` is a ``dict``: Treats ``columns`` as a
      mapping from input row keys to output CSV column headers (use
      ``collections.OrderedDict`` if explicit ordering is required).
    * ``rows`` of dicts, ``columns`` is an ``Iterable[str]``: Writes only the
      specified columns in the given order (all keys must exist in each row).
    * ``rows`` of sequences, ``columns`` is ``None``: Writes rows directly via
      ``csv.writer`` with no header.
    * ``rows`` of sequences, ``columns`` is an ``Iterable[str]``: Maps each
      row by position to ``columns`` and writes a header if ``header`` is
      ``True``.

    If ``rows`` is empty, logs an error and returns without writing.

    Args:
        wfp: Writable text file-like object receiving the CSV output.
        rows: Iterable of row mappings or indexable row sequences.
        header: Whether to write a header row when column names are present.
            Defaults to ``True``.
        columns: Optional column specification as a key-to-header mapping or an
            iterable of column names. Defaults to ``None``.
        **writer_kw: Additional keyword arguments forwarded to ``csv.writer``
            or ``csv.DictWriter`` (for dict rows or headerless sequences).

    Returns:
        None.

    Examples:
        >>> wfp = io.StringIO()
        >>> pipe(
        ...     [{'a': 1, 'b': 2}, {'a': 3, 'b': 4}],
        ...     csv_rows_to_fp(wfp),
        ... )
        >>> wfp.getvalue() == 'a,b\r\n1,2\r\n3,4\r\n'
        True
        >>> wfp = io.StringIO()
        >>> pipe(
        ...     [{'a': 1, 'b': 2}, {'a': 3, 'b': 4}],
        ...     csv_rows_to_fp(wfp, columns={'b': 'B', 'a': 'A'}),
        ... )
        >>> wfp.getvalue() in {
        ...     'A,B\r\n1,2\r\n3,4\r\n',
        ...     'B,A\r\n2,1\r\n4,3\r\n',
        ... }
        True
        >>> wfp = io.StringIO()
        >>> pipe(
        ...     [(1, 2), (3, 4)],
        ...     csv_rows_to_fp(wfp, columns=['a', 'b']),
        ... )
        >>> wfp.getvalue() == 'a,b\r\n1,2\r\n3,4\r\n'
        True
        >>> wfp = io.StringIO()
        >>> pipe([(1, 2), (3, 4)], csv_rows_to_fp(wfp))
        >>> wfp.getvalue() == '1,2\r\n3,4\r\n'
        True
        >>> wfp = io.StringIO()
        >>> pipe([], csv_rows_to_fp(wfp))
        >>> wfp.getvalue() == ''
        True
    """
    
    row_iter = iter(rows)

    try:
        first_row = next(row_iter)
    except StopIteration:
        log.error('No rows in row iterator... stopping, no write made.')
        return

    # If rows are passed as iterable of sequences, each row must be an
    # in-memory sequence like a list, tuple, or pvector (i.e. not an
    # iter or generator), otherwise, this will have the
    # __side-effect__ of exhausting the first row.
    rows_are_dicts = is_dict(first_row)
    columns_is_dict = is_dict(columns)

    rows = concatv([first_row], row_iter)
    if rows_are_dicts:
        if columns_is_dict:
            items = tuple(columns.items())
            rows = pipe(
                rows,
                map(lambda r: OrderedDict([
                    (to_c, r[from_c]) for from_c, to_c in items
                ])),
            )
            columns = list(columns.values())
        elif columns is None:
            rows = tuple(rows)
            columns = pipe(
                rows,
                map(call('keys')),
                cat_to_set,
                sorted,
            )
        else:                   # assuming columns is Iterable
            columns = tuple(columns)
            rows = pipe(
                rows,
                map(lambda r: {
                    c: r[c] for c in columns
                }),
            )
        writer = csv.DictWriter(wfp, columns, **writer_kw)
        if header:
            writer.writeheader()
    else:                       # assuming rows are Iterable
        if columns is not None:  # assuming columns is Iterable
            columns = tuple(columns)
            rows = pipe(
                rows,
                map(lambda r: {
                    c: r[i] for i, c in enumerate(columns)
                }),
            )
            writer = csv.DictWriter(wfp, columns)
            if header:
                writer.writeheader()
        else:
            writer = csv.writer(wfp, **writer_kw)
            
    writer.writerows(rows)

@curry
def csv_rows_to_path(path: Union[str, Path],
                     rows: Iterable[Union[dict, Sequence[str]]], *,
                     header: bool = True,
                     columns: Union[dict, Iterable[str]] = None,
                     **writer_kw):
    """Writes CSV rows to a file at ``path``.

    Expands ``~`` in ``path``, opens the file for writing, and delegates to
    ``csv_rows_to_fp``.

    Args:
        path: Destination filesystem path.
        rows: Iterable of row mappings or indexable row sequences.
        header: Whether to write a header row when column names are present.
            Defaults to ``True``.
        columns: Optional column specification passed to ``csv_rows_to_fp``.
            Defaults to ``None``.
        **writer_kw: Additional keyword arguments forwarded to
            ``csv_rows_to_fp``.

    Returns:
        None.

    Examples:
        >>> import tempfile
        >>> with tempfile.TemporaryDirectory() as tmpdir:
        ...     p = Path(tmpdir) / 'out.csv'
        ...     csv_rows_to_path(p, [{'a': 1, 'b': 2}])
        ...     p.read_text()
        'a,b\\n1,2\\n'
    """
    with Path(path).expanduser().open('w') as wfp:
        return csv_rows_to_fp(
            wfp, rows, header=header, columns=columns, **writer_kw
        )

@curry
def csv_rows_to_content(rows: Iterable[Union[dict, Sequence[str]]], *,
                        header: bool = True,
                        columns: Union[dict, Iterable[str]] = None,
                        **writer_kw):
    r"""Serializes CSV rows to an in-memory string.

    Writes ``rows`` into an ``io.StringIO`` buffer via ``csv_rows_to_fp`` and
    returns the resulting CSV text.

    Args:
        rows: Iterable of row mappings or indexable row sequences.
        header: Whether to write a header row when column names are present.
            Defaults to ``True``.
        columns: Optional column specification passed to ``csv_rows_to_fp``.
            Defaults to ``None``.
        **writer_kw: Additional keyword arguments forwarded to
            ``csv_rows_to_fp``.

    Returns:
        The serialized CSV string, or ``''`` if ``rows`` is empty.

    Examples:
        >>> csv_rows_to_content([{'a': 1, 'b': 2}])
        'a,b\r\n1,2\r\n'
        >>> csv_rows_to_content([(1, 2)], columns=['x', 'y'], header=False)
        '1,2\r\n'
    """
    buf = io.StringIO()
    csv_rows_to_fp(
        buf, rows, header=header, columns=columns, **writer_kw
    )
    return buf.getvalue()

