import typing as T
from typing import Union, Iterable
import functools
import re
import pprint
import gzip

import pyperclip

from .common import (
    is_dict, pipe, curry, map, filter, concatv, strip, vmap,
    is_seq, is_str, to_str, merge, compose_left, unique,
    take, noop,
)

from .. import logging

__all__ = [
    # text_processing
    'clipboard_copy', 'clipboard_paste', 'copy', 'paste',
    'difflines', 'escape_row', 'intlines', 'column_to_excel',
    'lines_without_comments', 'output_rows_to_clipboard', 'remove_comments', 
    'strip_comments', 'strip_comments_from_line', 'pformat', 'pfint', 'noansi', 
    'clip_text', 'clip_lines', 'strip_comments_from_lines', 'xlsx_to_clipboard', 
    'xorlines', 'html_list', 'columns_as_code', 'markdown_row', 'code_if', 'join_lines', 
    'table_lines', 'make_table', 'ascii_table', 'html_table', 'download_rows_html',
    'progressbar',
]

log = logging.new_log(__name__)

# ----------------------------------------------------------------------
#
# Comment handling functions
#
# ----------------------------------------------------------------------

@curry
def strip_comments_from_line(line: str, *, char='#'):
    """Strips comment text starting at ``char`` from a single line (curried).

    Args:
        line: Input line string.
        char: Comment delimiter character or substring. Defaults to ``'#'``.

    Returns:
        Substring of ``line`` before the first occurrence of ``char``, or
        ``line`` unchanged if ``char`` is absent.

    Examples:
        >>> strip_comments_from_line('host # gateway')
        'host '
        >>> strip_comments_from_line('host ; gw', char=';')
        'host '
    """
    return line[:line.index(char)] if char in line else line

@curry
def strip_comments_from_lines(lines: Iterable[str], *, char='#'):
    """Strips comments from each string in ``lines`` (curried).

    Args:
        lines: Iterable of line strings.
        char: Comment delimiter passed to ``strip_comments``. Defaults to
            ``'#'``.

    Returns:
        A ``tuple`` of lines with comments removed.

    Examples:
        >>> strip_comments_from_lines(['a # 1', 'b'])
        ('a ', 'b')
    """
    return pipe(
        lines,
        map(lambda l: strip_comments(l, char=char)),
        tuple,
    )

@curry
def strip_comments(data: Union[str, Iterable], *, char='#'):
    """Strips ``char`` comments from a single string or sequence of strings.

    Dispatches to ``strip_comments_from_lines`` for sequence inputs or
    ``strip_comments_from_line`` for string inputs. Also exported under the
    alias ``remove_comments``.

    Args:
        data: Single line string or sequence of line strings (``is_seq``).
        char: Comment delimiter character or substring. Defaults to ``'#'``.

    Returns:
        Comment-stripped string or tuple of strings.

    Raises:
        TypeError: If ``data`` is neither a ``str`` nor a sequence
            (``is_seq``).

    Examples:
        >>> strip_comments('foo # bar')
        'foo '
        >>> strip_comments(['a # 1', 'b # 2'])
        ('a ', 'b ')
    """
    match data:
        case lines if is_seq(lines):
            return strip_comments_from_lines(lines, char=char)
        case line if is_str(line):
            return strip_comments_from_line(line, char=char)
    raise TypeError(
        'Must provide either string (one line) or Iterable'
        ' type (multiple lines)'
    )
remove_comments = strip_comments

def progressbar(total: int, perc_increment: int):
    """Creates a stateful progress callback invoked at percentage milestones.

    Returns a counter function ``counter(log_func)`` that increments an
    internal call count against ``total`` and calls ``log_func(percent)`` each
    time progress crosses a new multiple of ``perc_increment``.

    Args:
        total: Total expected number of steps.
        perc_increment: Percentage step size between milestone notifications.

    Returns:
        A callable ``counter(log_func)`` taking a callback invoked with the
        crossed integer percentage milestone.

    Examples:
        >>> seen = []
        >>> tick = progressbar(4, 25)
        >>> for _ in range(4):
        ...     tick(seen.append)
        >>> seen
        [25, 50, 75, 100]
    """
    index, div = 1, 0
    def counter(log_func: T.Callable[[int], None]):
        nonlocal index, div
        perc = 100 * (index / total)
        ndiv, _ = divmod(perc, perc_increment)
        if ndiv > div:
            log_func(int(ndiv * perc_increment))
            div = ndiv
        index += 1
    return counter


# ----------------------------------------------------------------------
#
# Clipboard functions
#
# ----------------------------------------------------------------------

def clipboard_copy(content: str):
    """Copies ``content`` to the system clipboard via ``pyperclip.copy``.

    Also exported under the alias ``copy``.

    Args:
        content: Text content to copy to the clipboard.

    Returns:
        None.

    Examples:
        >>> clipboard_copy('hello')  # doctest: +SKIP
    """
    pyperclip.copy(content)
copy = clipboard_copy

def clipboard_paste():
    """Returns text currently stored on the system clipboard.

    Also exported under the alias ``paste``.

    Args:
        None.

    Returns:
        String retrieved from ``pyperclip.paste()``.

    Examples:
        >>> clipboard_paste()  # doctest: +SKIP
        'hello'
    """
    return pyperclip.paste()
paste = clipboard_paste

def xlsx_to_clipboard(content: str):
    """Copies ``content`` to the clipboard ensuring a trailing newline.

    Args:
        content: Text or bytes-like value formatted for spreadsheet pasting.

    Returns:
        None.

    Examples:
        >>> xlsx_to_clipboard('a\\tb')  # doctest: +SKIP
    """
    return pipe(
        content,
        to_str,
        lambda c: c if c.endswith('\n') else c + '\n',
        clipboard_copy,
    )

def escape_quotes(v):
    return v.replace('"', '""')

def escape_row(row: Iterable[str]):
    """Formats a row of strings as tab-separated, double-quoted Excel cells.

    Escapes internal double quotes by doubling them (``""``), wraps each cell
    in double quotes, and joins cells with ``'\\t'``.

    Args:
        row: Iterable of cell strings.

    Returns:
        Tab-separated row string suitable for pasting into Excel.

    Examples:
        >>> escape_row(['a "b" c', 'ok']) == '"a ""b"" c"\\t"ok"'
        True
    """
    return pipe(
        row,
        map(escape_quotes),
        map(lambda v: f'"{v}"'),
        '\t'.join,
    )

def column_to_excel(column: T.Sequence[T.Any]):
    """Formats a sequence of values as newline-separated, quoted Excel cells.

    Converts each value via ``str``, escapes internal quotes, wraps in double
    quotes, and joins with ``'\\n'``.

    Args:
        column: Sequence of cell values for a single column.

    Returns:
        Newline-separated string suitable for pasting into an Excel column.

    Examples:
        >>> column_to_excel([1, 'a"b'])
        '"1"\\n"a""b"'
    """
    return pipe(
        column,
        map(str),
        map(escape_quotes),
        map(lambda v: f'"{v}"'),
        '\n'.join,
    )

def output_rows_to_clipboard(rows: Iterable[Iterable]):
    """Formats rows via ``escape_row`` and copies them to the clipboard.

    Args:
        rows: Iterable of row iterables containing cell strings.

    Returns:
        None.

    Examples:
        >>> output_rows_to_clipboard([['a', 'b'], ['1', '2']])  # doctest: +SKIP
    """
    return pipe(
        rows,
        map(escape_row),
        '\n'.join,
        clipboard_copy,
    )

# ----------------------------------------------------------------------
#
# Line/content comparison functions
#
# ----------------------------------------------------------------------

def lines_without_comments(content: str):
    """Extracts unique non-empty comment-stripped lines from ``content``.

    Splits ``content`` into lines, strips ``#`` comments, discards empty
    lines, and returns a ``set``.

    Args:
        content: Multi-line string to parse.

    Returns:
        A ``set`` of non-empty lines with comments removed.

    Examples:
        >>> sorted(lines_without_comments('a\\n# skip\\nb\\na\\n'))
        ['a', 'b']
    """
    return pipe(
        content.splitlines(),
        strip_comments,
        filter(None),
        set,
    )

def difflines(A: str, B: str):
    """Returns sorted non-comment lines present in ``A`` but not in ``B``.

    Args:
        A: First multi-line string.
        B: Second multi-line string to subtract from ``A``.

    Returns:
        Sorted list of unique lines from ``A`` absent in ``B``.

    Examples:
        >>> difflines('a\\nb\\n# c', 'b\\nd')
        ['a']
    """
    linesA = lines_without_comments(A)
    linesB = lines_without_comments(B)
    return pipe(linesA - linesB, sorted)

def intlines(A: str, B: str):
    """Returns sorted non-comment lines common to both ``A`` and ``B``.

    Args:
        A: First multi-line string.
        B: Second multi-line string.

    Returns:
        Sorted list of unique lines present in both ``A`` and ``B``.

    Examples:
        >>> intlines('a\\nb', 'b\\nc')
        ['b']
    """
    linesA = lines_without_comments(A)
    linesB = lines_without_comments(B)
    return pipe(linesA & linesB, sorted)

def xorlines(A: str, B: str):
    """Returns sorted non-comment lines in either ``A`` or ``B``, not both.

    Args:
        A: First multi-line string.
        B: Second multi-line string.

    Returns:
        Sorted list of unique lines in the symmetric difference of ``A`` and
        ``B``.

    Examples:
        >>> xorlines('a\\nb', 'b\\nc')
        ['a', 'c']
    """
    linesA = lines_without_comments(A)
    linesB = lines_without_comments(B)
    return pipe(linesA ^ linesB, sorted)


# ----------------------------------------------------------------------
#
# HTML conversion functions
#
# ----------------------------------------------------------------------

def html_list(items):
    """Formats non-empty stripped items as an HTML ``<ul>`` list.

    Returns ``''`` when no non-empty items remain, or the single item itself
    (without ``<ul>`` wrapping) when only one non-empty item remains.

    Args:
        items: Iterable of strings.

    Returns:
        Empty string, single stripped string, or ``<ul><li>...</li></ul>``
        HTML fragment.

    Examples:
        >>> html_list(['  one ', ''])
        'one'
        >>> html_list(['one', 'two'])
        '<ul><li>one</li><li>two</li></ul>'
    """
    items = pipe(
        items,
        map(strip()),
        filter(None),
        tuple,
    )

    if not items:
        return ''

    if len(items) == 1:
        return items[0]

    return pipe(
        concatv(
            ['<ul>'],
            [f'<li>{i}</li>' for i in items],
            ['</ul>'],
        ),
        ''.join
    )

# ----------------------------------------------------------------------
#
# Text formatting convenience functions
#
# ----------------------------------------------------------------------

@functools.wraps(pprint.pformat)
@curry
def pformat(obj: T.Any, **kw):
    """Formats ``obj`` as a pretty-printed string (curried ``pprint.pformat``).

    Also exported as ``pfint`` with ``underscore_number=True``.

    Args:
        obj: Arbitrary Python object to format.
        **kw: Additional keyword arguments forwarded to ``pprint.pformat``.

    Returns:
        Pretty-printed string representation of ``obj``.

    Examples:
        >>> pformat({'a': 1})
        "{'a': 1}"
    """
    return pprint.pformat(obj, **kw)
pfint = pformat(underscore_number=True)

def noansi(text: str):
    """Removes ANSI color/style escape sequences from ``text``.

    Args:
        text: Input string possibly containing ANSI escape codes.

    Returns:
        String with ANSI CSI sequences removed.

    Examples:
        >>> noansi('\\x1b[31mred\\x1b[0m')
        'red'
    """
    return re.sub(r'\x1b\[[0-9;]*m', '', text)

@curry
def clip_text(length, text, buf=' [...] ') -> str:
    """Truncates the middle of ``text`` when its length exceeds ``2 * length``.

    Converts ``text`` via ``to_str`` and preserves roughly ``length // 2``
    characters from the start and end separated by ``buf``.

    Args:
        length: Half-threshold controlling truncation (truncates when
            ``len(text) > length * 2``).
        text: Input string or bytes-like value.
        buf: Separator inserted between the kept prefix and suffix. Defaults
            to ``' [...] '``.

    Returns:
        Original string if ``len(text) <= length * 2``, otherwise the clipped
        string.

    Examples:
        >>> clip_text(4, 'abcdefghijkl')
        'ab [...] kl'
    """
    text = to_str(text)
    if len(text) > length * 2:
        if length % 2 == 0:
            l, r = (length // 2, length // 2)
        else:
            l, r = (length // 2, (length // 2 + 1))
        return text[:l] + buf + text[-r:]
    return text

@curry
def clip_lines(length: int, sequence: T.Sequence[str], *, 
               buffer_text:str = None,
               buffer_pad:str = None) -> T.Sequence[str]:
    """Truncates the middle of ``sequence`` when it has more than ``length`` items.

    Keeps the leading and trailing halves totaling ``length`` elements and
    inserts a summary marker string between them.

    Args:
        length: Maximum number of original elements to keep before clipping.
        sequence: Input iterable/sequence of strings.
        buffer_text: Custom marker text inserted between head and tail.
            Defaults to ``'[<N> items removed]'``.
        buffer_pad: Optional padding string prepended and appended to
            ``buffer_text``. Defaults to ``None``.

    Returns:
        A tuple of lines, clipped with a summary line if longer than
        ``length``.

    Examples:
        >>> clip_lines(2, ['a', 'b', 'c', 'd'])
        ('a', '[2 items removed]', 'd')
    """
    sequence = tuple(sequence)
    if len(sequence) > length:
        if length % 2 == 0:
            l, r = (length // 2, length // 2)
        else:
            l, r = (length // 2, (length // 2 + 1))
        text = buffer_text or f'[{(len(sequence) - r)-l} items removed]'
        pad = buffer_pad or ''
        buffer_str = pad + text + pad
        return sequence[:l] + (buffer_str,) + sequence[-r:]
    return sequence

@curry
def columns_as_code(columns_as_code: T.Sequence[int|str], 
                    row: T.Dict[str, T.Any] | T.Sequence[T.Any]):
    """Wraps selected columns/indices of ``row`` in Markdown backticks.

    Falsy cell values become ``''`` instead of empty backticks.

    Args:
        columns_as_code: Sequence of dictionary keys (if ``row`` is a dict) or
            integer indices (if ``row`` is a sequence) to format as code.
        row: Row dictionary or sequence.

    Returns:
        A new ``dict`` or ``tuple`` with specified entries wrapped in
        backticks.

    Examples:
        >>> columns_as_code(['a'], {'a': 'ls', 'b': 'ok'})
        {'a': '`ls`', 'b': 'ok'}
        >>> columns_as_code([0], ['ls', 'ok'])
        ('`ls`', 'ok')
    """
    columns = pipe(columns_as_code, unique, tuple)
    if is_dict(row):
        return merge(
            row,
            {c: f'`{row[c]}`' if row[c] else '' for c in columns},
        )
    # assuming it's a sequence
    return tuple(
        (f'`{v}`' if v else '') if i in columns else v
        for i, v in enumerate(row)
    )

def markdown_row(row: T.Sequence[T.Any]):
    """Formats a sequence of cell values as a Markdown table row.

    Args:
        row: Sequence of cell values converted via ``str``.

    Returns:
        Markdown row string framed with ``'| '`` and ``' |'``.

    Examples:
        >>> markdown_row(['a', 1])
        '| a | 1 |'
    """
    return (
        '| ' + pipe(
            row,
            map(str),
            ' | '.join,
        ) + ' |'
    )

def code_if(s: str):
    """Wraps ``s`` in Markdown backticks if truthy, else returns ``''``.

    Args:
        s: Input string.

    Returns:
        ``f'`{s}`'`` if ``s`` is truthy, otherwise ``''``.

    Examples:
        >>> (code_if('cmd'), code_if(''))
        ('`cmd`', '')
    """
    return f'`{s}`' if s else ''

def join_lines(sep: str, pre: str = None, post: str = None, 
               top_n: int = None):
    """Decorator joining a generator's output with ``sep``, ``pre``, and ``post``.

    Args:
        sep: Separator string used to join items.
        pre: Optional prefix string prepended to the output. Defaults to
            ``None``.
        post: Optional suffix string appended to the output. Defaults to
            ``None``.
        top_n: Optional maximum number of yielded items to include. Defaults to
            ``None``.

    Returns:
        A decorator turning a generator function into a string-returning
        callable.

    Examples:
        >>> @join_lines(',', pre='[', post=']')
        ... def nums():
        ...     yield 1
        ...     yield 2
        >>> nums()
        '[1,2]'
    """
    def wrapper(func):
        @functools.wraps(func)
        def joiner(*a, **kw):
            return (pre if pre else '') + pipe(
                func(*a, **kw),
                take(top_n) if top_n else noop,
                map(to_str),
                sep.join,
            ) + (post if post else '')
        return joiner
    return wrapper

def table_lines(columns: T.Sequence[str], align: str = None,
                top_n: int = None):
    """Decorator building a Markdown table from a generator yielding row lines.

    Prepends a Markdown header for ``columns`` and separator row ``align``
    before joining yielded lines with newlines via ``join_lines``.

    Args:
        columns: Header column names.
        align: Optional custom Markdown alignment separator line. Defaults to
            left-aligned ``'|:--...|'``.
        top_n: Optional maximum number of data rows to include. Defaults to
            ``None``.

    Returns:
        A decorator wrapping a row-line generator function.

    Examples:
        >>> @table_lines(['A', 'B'])
        ... def rows():
        ...     yield '| 1 | 2 |'
        >>> rows()
        '| A | B |\\n|:--|:--|\\n| 1 | 2 |\\n'
    """
    pre = '| ' + pipe(columns, map(str), ' | '.join) + ' |\n'
    pre += (
        align if align else (('|:--' * len(columns)) + '|')
    ) + '\n'
    return join_lines('\n', pre=pre, post='\n', top_n=top_n)

@curry
def make_table(columns: T.Sequence[str], 
               col_map=None, columns_as_code: T.Sequence[int] = None, 
               pad: bool = False, max_rows: int = None, no_header: bool = False):
    """Builds a function that formats row dicts or sequences as a Markdown table.

    Also exported as ``ascii_table`` with ``pad=True``.

    Args:
        columns: Sequence of column keys (for dict rows) or column headers (or
            ``None`` to infer from the first row).
        col_map: Optional mapping from ``columns`` keys to display header
            names. Defaults to ``None``.
        columns_as_code: Optional sequence of column indices to wrap in
            backticks. Defaults to ``None``.
        pad: Whether to center-pad headers and left-align cells to column width.
            Defaults to ``False``.
        max_rows: Optional row limit triggering middle elision. Defaults to
            ``None``.
        no_header: If ``True``, omits the Markdown header and separator rows.
            Defaults to ``False``.

    Returns:
        A callable ``maker(rows) -> str`` rendering ``rows`` as a Markdown
        table (or ``''`` if ``rows`` is empty).

    Examples:
        >>> pipe(
        ...     [{'a': 1, 'b': 2}, {'a': 3, 'b': 4}],
        ...     make_table(['a', 'b'], {'a': 'ColA', 'b': 'ColB'}),
        ...     print,
        ... )
        | ColA | ColB |
        |:-----|:-----|
        | 1 | 2 |
        | 3 | 4 |
    """
    columns_as_code = columns_as_code or []
    def maker(rows):
        rows = list(rows)
        if not rows:
            return ''

        nonlocal columns, col_map, max_rows

        if columns is None:
            if is_dict(rows[0]):
                columns = tuple(rows[0].keys())
            else:
                columns = [''] * len(rows[0])

        if col_map:
            header = [col_map[c] for c in columns]
        else:
            header = columns

        if max_rows:
            new = rows[:max_rows // 2]
            elide = [''] * len(header)
            elide[0] = f'{len(rows) - max_rows} rows elided'
            new.extend([['']*len(header), elide, ['']*len(header)])
            new.extend(rows[max_rows // 2:])
            rows = new

        if is_seq(rows[0]):
            value_f = lambda _i, r: [(r[i] if i < len(r) else '') 
                                     for i, _c in enumerate(columns)]
            enum_row = lambda r: r
        else:
            enum_row = lambda r: [r.get(c, '') for c in columns]
            value_f = lambda _i, r: enum_row(r)

        if pad:
            max_col_widths = [0 for v in header]
            for row in [header] + [enum_row(row) for row in rows]:
                for j, value in enumerate(row):
                    width = len(str(value))
                    if width > max_col_widths[j]:
                        max_col_widths[j] = width

            header = [str(h).center(max_col_widths[j]) for j, h in enumerate(header)]
            old_value_f = value_f
            value_f = lambda i, row: [
                str(v).ljust(max_col_widths[j]) 
                for j, v in enumerate(old_value_f(i, row))
            ]

        if not no_header:
            yield '| ' + ' | '.join(header) + ' |'
            yield '|:' + pipe(
                header,
                map(lambda h: '-'*(len(h) + 1)),
                '|:'.join,
            )+ '|'

        M = len(header)
        for i, row in enumerate(rows[:max_rows]):
            try:
                values = value_f(i, row)
            except:
                log.exception(row)
                raise
            code_cols = set(concatv(
                columns_as_code, pipe(
                    columns_as_code,
                    map(lambda i: i + M),
                )
            ))
            yield '| ' + pipe(
                values,
                enumerate,
                vmap(lambda i, v: (f'`{v}`' if v not in {'', None} else '') if i in code_cols else v),
                map(str),
                ' | '.join
            ) + ' |'

    return compose_left(maker, '\n'.join)
ascii_table = make_table(pad=True)

@curry
def html_table(columns: T.Sequence[str], 
               col_map=None, columns_as_code: T.Sequence[int] = None, 
               pad: bool = False):
    """Builds a function that formats row dicts or sequences as an HTML table.

    Args:
        columns: Sequence of column keys (for dict rows) or column headers (or
            ``None`` to infer keys from the first row).
        col_map: Optional mapping from ``columns`` keys to display header
            names. Defaults to ``None``.
        columns_as_code: Optional sequence of column indices to wrap in
            ``<code>...</code>`` tags. Defaults to ``None``.
        pad: Whether to pad header and cell strings to column width. Defaults
            to ``False``.

    Returns:
        A callable ``maker(rows) -> str`` rendering ``rows`` as a
        ``<table border=1>...</table>`` string (or ``''`` if empty).

    Examples:
        >>> out = html_table(['a'], {'a': 'ColA'})([{'a': 1}])
        >>> '<table border=1>' in out and '<td> 1</td>' in out
        True
    """
    columns_as_code = columns_as_code or []
    def maker(rows):
        rows = tuple(rows)
        if not rows:
            return ''
        
        nonlocal columns, col_map
        if columns is None:
            columns = tuple(rows[0].keys())

        if col_map:
            header = [col_map[c] for c in columns]
        else:
            header = columns

        if is_seq(rows[0]):
            value_f = lambda _i, r: [(r[i] if i < len(r) else '') 
                                     for i, _c in enumerate(columns)]
            enum_row = lambda r: r
        else:
            enum_row = lambda r: [r.get(c, '') for c in columns]
            value_f = lambda _i, r: enum_row(r)

        if pad:
            max_col_widths = [0 for v in header]
            for row in [header] + [enum_row(row) for row in rows]:
                for j, value in enumerate(row):
                    width = len(str(value))
                    if width > max_col_widths[j]:
                        max_col_widths[j] = width

            header = [str(h).center(max_col_widths[j]) for j, h in enumerate(header)]
            old_value_f = value_f
            value_f = lambda i, row: [
                str(v).ljust(max_col_widths[j]) 
                for j, v in enumerate(old_value_f(i, row))
            ]
            
        yield '<table border=1>'
        yield '<thead>'
        yield '<tr>'
        yield '<th> ' + '</th><th>'.join(header) + '</th>'
        yield '</tr>'
        yield '</thead>'
        yield '<tbody>'
        for i, row in enumerate(rows):
            try:
                values = value_f(i, row)
            except:
                log.exception(row)
                raise
            yield '<tr>'
            yield '<td> ' + pipe(
                values,
                enumerate,
                vmap(lambda i, v: f'<code>{v}</code>' if i in columns_as_code else v),
                map(str),
                '</td><td>'.join
            ) + '</td>'
            yield '</tr>'
        yield '</tbody>'
        yield '</table>'

    return compose_left(maker, '\n'.join)

_download_table_bp = '''
<script>
var rows_base64_{rows_md5} = (
    // ROW_CSV_{rows_md5}_CONTENT_START
    "{rows_gzip_b64}"
    // ROW_CSV_{rows_md5}_CONTENT_END
);
var rows_csv_content_{rows_md5} = (
  "data:application/vnd.ms-excel;base64," + pako.inflate(
    Uint8Array.from(
      atob(rows_base64_{rows_md5}), function(c){{return c.charCodeAt(0);}}
    ), {{to: 'string'}}
  )
);
function download_rows_csv_{rows_md5}() {{
    var element = document.createElement('a');
    element.setAttribute('href', rows_csv_content_{rows_md5});
    element.setAttribute('download', 'content-{rows_md5}.csv');

    element.style.display = 'none';
    document.body.appendChild(element);

    element.click();

    document.body.removeChild(element);
}}
</script>
<button class="btn btn-sm btn-primary" type="button" onclick="download_rows_csv_{rows_md5}();">{button_text}</button>
'''

@curry
def download_rows_html(rows, button_text=None, **csv_rows_kwargs):
    """Generates an HTML button and JS snippet to download ``rows`` as CSV.

    Serializes ``rows`` using ``csv_rows_to_content``, base64-encodes,
    gzip-compresses, and base64-encodes the payload for client-side ``pako``
    inflation on click.

    Args:
        rows: Iterable of row dicts or sequences passed to
            ``csv_rows_to_content``.
        button_text: Label shown on the HTML download button. Defaults to
            ``'Download Rows'``.
        **csv_rows_kwargs: Additional keyword arguments forwarded to
            ``csv_rows_to_content``.

    Returns:
        HTML string containing the inline ``<script>`` and ``<button>``.

    Examples:
        >>> html = download_rows_html([{'a': 1}], button_text='Export')
        >>> '<button' in html and '>Export</button>' in html
        True
    """
    from .csv import csv_rows_to_content
    from .common import to_bytes
    from .hashing import b64encode, b64encode_str, md5
    button_text = button_text or 'Download Rows'
    rows_gzip_b64 = pipe(
        rows,
        csv_rows_to_content(**csv_rows_kwargs),
        to_bytes,
        b64encode,
        gzip.compress,
        b64encode_str,
    )
    rows_md5 = md5(rows_gzip_b64)
    return _download_table_bp.format(
        rows_gzip_b64=rows_gzip_b64, 
        rows_md5=rows_md5,
        button_text=button_text,
    )
