from pathlib import Path
from typing import Union
import datetime as _datetime
from datetime import datetime, date

from pymaybe import Nothing
import dateutil.parser
import dateutil.tz

from .common import pipe, curry

__all__ = [
    # time
    'maybe_dt', 'parse_dt', 'to_dt', 'date_to_datetime', 'to_local',
]

# ----------------------------------------------------------------------
#
# Time-oriented functions
#
# ----------------------------------------------------------------------

def date_to_datetime(d: date):
    """Converts a ``datetime.date`` to a ``datetime.datetime`` at midnight.

    Args:
        d: Input ``datetime.date`` object.

    Returns:
        A ``datetime.datetime`` representing ``00:00:00`` on date ``d``.

    Examples:
        >>> date_to_datetime(date(2025, 1, 2))
        datetime.datetime(2025, 1, 2, 0, 0)
    """
    return datetime.combine(d, _datetime.time(0))

def maybe_dt(ts, *, default=Nothing()):
    """Parses ``ts`` into a ``datetime``, returning ``default`` on failure.

    Passes ``datetime`` values through, promotes ``date`` values via
    ``date_to_datetime``, and parses string timestamps using ``parse_dt``.
    Falsy values or unparseable inputs return ``default``.

    Args:
        ts: Timestamp string, ``date``, or ``datetime`` to convert.
        default: Fallback value returned if ``ts`` is falsy or cannot be
            parsed. Defaults to ``Nothing()``.

    Returns:
        A ``datetime.datetime`` object, or ``default``.

    Examples:
        >>> maybe_dt('2025-01-02T03:04:05')
        datetime.datetime(2025, 1, 2, 3, 4, 5)
        >>> maybe_dt('not-a-date', default=None) is None
        True
    """
    if isinstance(ts, datetime):
        return ts
    if isinstance(ts, date):
        return date_to_datetime(ts)

    if not bool(ts):
        return default

    try:
        return parse_dt(ts)
    except (ValueError, TypeError):
        return default

def parse_dt(ts: str, local=False):
    """Parses a timestamp string using ``dateutil.parser.parse``.

    Args:
        ts: Timestamp string to parse.
        local: If truthy, converts the parsed ``datetime`` to the local
            timezone via ``astimezone(dateutil.tz.tzlocal())``. Defaults to
            ``False``.

    Returns:
        A parsed ``datetime.datetime`` object.

    Examples:
        >>> parse_dt('2025-01-02 12:30:00')
        datetime.datetime(2025, 1, 2, 12, 30)
    """
    dt = dateutil.parser.parse(ts)
    if local:
        return dt.astimezone(dateutil.tz.tzlocal())
    return dt

def to_local(dt: datetime):
    """Converts ``dt`` to the system's local timezone.

    Args:
        dt: Input ``datetime.datetime`` object.

    Returns:
        A timezone-aware ``datetime.datetime`` in ``dateutil.tz.tzlocal()``.

    Examples:
        >>> dt = to_local(datetime(2025, 1, 2, tzinfo=_datetime.timezone.utc))
        >>> dt.tzinfo is not None
        True
    """
    return dt.astimezone(dateutil.tz.tzlocal())

@curry
def to_dt(value, default=datetime.fromtimestamp(0), local: bool=False, **du_kw):
    """Attempts to parse ``value`` into a ``datetime``, returning ``default``.

    Passes existing ``datetime`` or ``date`` objects through unchanged. For
    other values, tries ``dateutil.parser.parse(value, **du_kw)``,
    ``dateutil.parser.parse(value, dayfirst=True)``, and compact format
    ``%Y%m%dT%H%M%S%f`` in order.

    Args:
        value: Timestamp string, ``date``, or ``datetime`` to parse.
        default: Fallback value returned if all parsing attempts fail. Defaults
            to the Unix epoch (``datetime.fromtimestamp(0)``).
        local: If ``True`` and the parsed result has timezone info, converts it
            to the local timezone. Defaults to ``False``.
        **du_kw: Additional keyword arguments passed to the first
            ``dateutil.parser.parse`` call.

    Returns:
        A parsed ``datetime`` (or ``date`` if passed directly), or ``default``.

    Examples:
        >>> to_dt('20190131T130506123456')
        datetime.datetime(2019, 1, 31, 13, 5, 6, 123456)
        >>> to_dt('invalid', default=None) is None
        True
    """
    if isinstance(value, datetime):
        return value
    if isinstance(value, date):
        return value
    try_except = [
        (lambda v: dateutil.parser.parse(v, **du_kw), 
         (ValueError, TypeError)),
        (lambda v: dateutil.parser.parse(v, dayfirst=True), 
         (ValueError, TypeError)),
        (lambda v: datetime.strptime(v, "%Y%m%dT%H%M%S%f"),
         (ValueError, TypeError)),
    ]
    for func, excepts in try_except:
        try:
            output = func(value)
            if output.tzname() and local:
                return output.astimezone(dateutil.tz.tzlocal())
            return output
        except excepts:
            continue
    return default

