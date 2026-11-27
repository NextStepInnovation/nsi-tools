import re
import math
import socket
import contextlib
from pathlib import Path
from typing import Union
import typing as T
from ipaddress import (
    ip_address, ip_interface, ip_network, IPv4Address, IPv6Address,
    IPv4Network, IPv6Network,
)
IpNetwork = IPv4Network | IPv6Network

import ifcfg

from .common import (
    pipe, partial, compose, curry, mapcat,
    new_log, sort_by, strip, to_str, map, filter,
)
from .text_processing import strip_comments

__all__ = [
    # ips
    'current_ip', 'current_ipv4', 'current_ipv6', 'free_port', 'get_ips_from_content',
    'get_ips_from_file', 'get_ips_from_lines', 'get_ips_from_str', 
    'get_networks_from_content', 'get_networks_from_file',
    'get_networks_from_lines', 'get_slash', 'get_slash_from_mask', 'in_ip_range', 
    'ip_only_re', 'ip_re', 'ip_relaxed_re', 'ip_to_seq', 'ip_tuple', 
    'is_comma_sep_ip', 'is_interface', 'to_ipv4', 'to_ip_obj', 'to_network',
    'is_ip', 'is_ip_range', 'is_ipv4', 'is_network', 'get_ip_filter',
    'sort_ips', 'sortips', 'unzpad', 'zpad',
]

log = new_log(__name__)

# ----------------------------------------------------------------------
#
# IP address/networking functions
#
# ----------------------------------------------------------------------

ip_re = re.compile(
    r'(?:(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}'
    r'(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(?![\d\.]+)'
)
ip_relaxed_re = re.compile(
    r'(?:(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}'
    r'(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])'
)
ip_only_re = re.compile(f'^{ip_re.pattern}$')

# def windows_ipconfig():
#     ipconfig = subprocess.getoutput('ipconfig /all')
#     config_re = re.compile(r'^Windows IP Configuration\s+Host Name . . . . . . . . . . . . : (?<host>.*)(?:\s+[\w ]*[. ]*: .*\n)*?\n', re.M)
#     #     r'^',
#     # ]
#     int_re = [
#         r"^(?P<device>\w.+):",
#         r"^   Physical Address. . . . . . . . . : (?P<ether>[ABCDEFabcdef\d-]+)",
#         r"^   IPv4 Address. . . . . . . . . . . : (?P<inet4>[^\s\(]+)",
#         r"^   IPv6 Address. . . . . . . . . . . : (?P<inet6>[ABCDEFabcdef\d\:\%]+)",
#         r"^\s+Default Gateway . . . . . . . . . : (?P<default_gateway>[^\s\(]+)",
#     ]

def to_ipv4(ip: str):
    """Extracts or normalizes an IPv4 address string from ``ip``.

    Handles plain IPv4 strings, IPv4-mapped IPv6 addresses, and strings
    containing an embedded IPv4 address matched by ``ip_re``. Returns ``ip``
    unchanged if no IPv4 address can be extracted.

    Args:
        ip: IP address string or text containing an IPv4 address.

    Returns:
        Normalized IPv4 address string, or ``ip`` unchanged on failure.

    Examples:
        >>> to_ipv4('::ffff:192.0.2.1')
        '192.0.2.1'
        >>> to_ipv4('host 10.0.0.1 up')
        '10.0.0.1'
    """
    try:
        match ip_address(ip):
            case IPv4Address() as ipv4:
                return str(ipv4)
            case IPv6Address() as ipv6:
                ipv4 = ipv6.ipv4_mapped
                if ipv4:
                    return str(ipv4)
            case unhandled:
                log.error(
                    f'Could not determine IP for {repr(ip)}'
                )
    except ValueError:
        pass
    match = ip_re.search(ip)
    if match:
        return match.group()
    return ip

IpObject = IPv4Address|IPv6Address|IPv4Network|IPv6Network
def to_ip_obj(ip: str) -> None|IpObject:
    """Parses ``ip`` into an ``ipaddress`` address, interface, or network object.

    Checks ``is_ip``, then ``is_interface``, then ``is_network`` (so CIDR
    notation such as ``'10.0.0.0/24'`` returns an ``IPv4Interface``). Logs an
    error and returns ``None`` if ``ip`` is invalid.

    Args:
        ip: IP address, interface (``'10.0.0.1/24'``), or CIDR network string.

    Returns:
        An ``IPv4Address``, ``IPv6Address``, ``IPv4Interface``,
        ``IPv6Interface``, ``IPv4Network``, ``IPv6Network``, or ``None``.

    Examples:
        >>> to_ip_obj('10.0.0.1')
        IPv4Address('10.0.0.1')
        >>> to_ip_obj('10.0.0.0/24')
        IPv4Interface('10.0.0.0/24')
    """
    if is_ip(ip):
        return ip_address(ip)
    elif is_interface(ip):
        return ip_interface(ip)
    elif is_network(ip):
        return ip_network(ip)
    log.error(
        f'Could not translate {repr(ip)} into an IP object'
    )

def to_network(ip_data: str) -> T.Optional[IpNetwork]:
    """Parses ``ip_data`` into an ``IPv4Network`` or ``IPv6Network``.

    Logs an error and returns ``None`` if ``ip_data`` cannot be parsed by
    ``to_ip_obj``.

    Args:
        ip_data: IP address or CIDR network string.

    Returns:
        An ``IPv4Network`` or ``IPv6Network`` object, or ``None``.

    Examples:
        >>> to_network('10.0.0.1')
        IPv4Network('10.0.0.1/32')
        >>> to_network('10.0.0.0/24')
        IPv4Network('10.0.0.0/24')
    """
    ip_obj = to_ip_obj(ip_data)
    if ip_obj:
        return ip_network(ip_obj)
    log.error(
        f'Cannot translate {repr(ip_data)} to an IP network'
    )

def get_ip_filter(ips: T.Sequence[str]) -> T.Callable[[str], bool]:
    """Builds a membership predicate matching IPs/networks against ``ips``.

    Args:
        ips: Sequence of IP address or CIDR network strings defining the
            allowed target ranges.

    Returns:
        A predicate ``ip_filter(ip) -> bool`` returning ``True`` if ``ip``
        falls within any network in ``ips``.

    Examples:
        >>> pred = get_ip_filter(['10.0.0.0/24'])
        >>> (pred('10.0.0.5'), pred('192.168.1.1'))
        (True, False)
    """
    networks: T.Sequence[IpNetwork] = pipe(
        ips,
        map(to_network),
        tuple,
    ) # type: ignore
    def ip_filter(ip: str, networks=networks):
        ip_net = to_network(ip)
        if ip_net:
            for network in networks:
                if network.supernet_of(ip_net): # type: ignore
                    return True
        return False
    return ip_filter

def default_interface() -> dict:
    return ifcfg.get_parser().default_interface # type: ignore

def current_ip(ip_version):
    """Returns the IP interface of the host's default gateway interface.

    Also exported as partially applied ``current_ipv4`` and ``current_ipv6``.

    Args:
        ip_version: Address family key, either ``'v4'`` or ``'v6'``.

    Returns:
        An ``ip_interface`` object for the default interface, or ``None`` if
        unavailable.

    Examples:
        >>> current_ip('v4')  # doctest: +SKIP
        IPv4Interface('192.168.1.10/24')
    """
    ip_key = {
        'v4': 'inet',
        'v6': 'inet6',
    }

    default = default_interface()
    ip = default.get(ip_key[ip_version])
    netmask = default.get('netmask')
    if ip and netmask:
        return ip_interface(
            f'{ip}/{get_slash_from_mask(netmask)}'
        )
    # if default[
    # return maybe_pipe(
    #     ifcfg.interfaces().items(),
    #     # vmap(lambda iface, d: 
    #     # netifaces.gateways(),
    #     get('default'),
    #     get(ip_version),
    #     second,
    #     # netifaces.ifaddresses,
    #     get(ip_version),
    #     maybe_first,
    #     lambda d: ip_interface(
    #         f'{d["addr"]}/{get_slash_from_mask(d["netmask"])}'
    #     )
    # )

current_ipv4 = partial(current_ip, 'v4')
current_ipv6 = partial(current_ip, 'v6')

def is_ipv4(ip: Union[str, int]):
    """Checks whether ``ip`` parses as an IPv4 address.

    Args:
        ip: IP address string or integer.

    Returns:
        ``True`` if ``ip_address(ip).version == 4``, otherwise ``False``.

    Examples:
        >>> (is_ipv4('10.0.0.1'), is_ipv4('::1'), is_ipv4('bad'))
        (True, False, False)
    """
    try:
        return ip_address(ip).version == 4
    except ValueError:
        return False

def is_ip(ip: Union[str, int]):
    """Checks whether ``ip`` is a valid IPv4 or IPv6 address.

    Args:
        ip: IP address string or integer.

    Returns:
        ``True`` if ``ip_address(ip)`` succeeds, otherwise ``False``.

    Examples:
        >>> (is_ip('10.0.0.1'), is_ip('::1'), is_ip('10.0.0.0/24'))
        (True, True, False)
    """
    try:
        ip_address(ip)
        return True
    except ValueError:
        return False

def is_interface(iface):
    """Checks whether ``iface`` is a valid IP interface specification.

    Args:
        iface: IP interface string (for example, ``'10.0.0.1/24'``).

    Returns:
        ``True`` if ``ip_interface(iface)`` succeeds, otherwise ``False``.

    Examples:
        >>> (is_interface('10.0.0.1/24'), is_interface('bad'))
        (True, False)
    """
    try:
        ip_interface(iface)
        return True
    except ValueError:
        return False

def is_network(inet):
    """Checks whether ``inet`` is a valid strict IP network specification.

    Args:
        inet: CIDR network string (for example, ``'10.0.0.0/24'``).

    Returns:
        ``True`` if ``ip_network(inet)`` succeeds, otherwise ``False``.

    Examples:
        >>> (is_network('10.0.0.0/24'), is_network('10.0.0.1/24'))
        (True, False)
    """
    try:
        ip_network(inet)
        return True
    except ValueError:
        return False

def get_slash(inet: str | IpNetwork):
    """Computes the IPv4 CIDR prefix length from ``inet``.

    Args:
        inet: IPv4 network string or ``IPv4Network`` object.

    Returns:
        Integer CIDR prefix length (for example, ``24`` for a ``/24``).

    Examples:
        >>> get_slash('10.0.0.0/24')
        24
    """
    return 32 - int(math.log2(ip_network(inet).num_addresses))

def get_slash_from_mask(mask: str):
    """Converts a subnet mask string into its CIDR prefix length.

    Args:
        mask: IPv4 or IPv6 netmask string (for example, ``'255.255.255.0'``).

    Returns:
        Integer CIDR prefix length.

    Examples:
        >>> get_slash_from_mask('255.255.255.0')
        24
    """
    addr = ip_interface(mask).ip
    max_slash = 32 if addr.version == 4 else 128
    max_int = 2**32 if addr.version == 4 else 2**128
    return max_slash - int(math.log2(max_int - int(addr)))

def is_comma_sep_ip(cs_ip):
    """Checks whether ``cs_ip`` is a comma-separated list of valid IPs.

    Args:
        cs_ip: Input string to inspect.

    Returns:
        ``True`` if ``cs_ip`` contains ``','`` and every comma-delimited token
        passes ``is_ip``, otherwise ``False``.

    Examples:
        >>> (is_comma_sep_ip('1.1.1.1,2.2.2.2'), is_comma_sep_ip('1.1.1.1'))
        (True, False)
    """
    return ',' in cs_ip and all(is_ip(v) for v in cs_ip.split(','))

def is_ip_range(ip_range):
    """Checks whether ``ip_range`` matches ``'a.b.c.start-end'`` IPv4 syntax.

    Args:
        ip_range: Range string to check (for example, ``'10.0.0.1-10'``).

    Returns:
        ``True`` if ``ip_range`` has a valid IPv4 base and a numeric final
        octet bound between 0 and 255, otherwise ``False``.

    Examples:
        >>> (is_ip_range('10.0.0.1-10'), is_ip_range('10.0.0.1'))
        (True, False)
    """
    if '-' in ip_range:
        parts = ip_range.split('-')
        if len(parts) == 2:
            base, last = parts
            if is_ipv4(base) and last.isdigit() and (0 <= int(last) <= 255):
                return True
    return False

@curry
def ip_to_seq(ip, expand_network: bool=True) -> T.Sequence[str]:
    """Expands an IP, CIDR network, interface, list, or range to IP strings.

    Supports single IPs, CIDR networks, IP interface designations,
    comma-separated IPs, and ``a.b.c.start-end`` IPv4 ranges.

    Args:
        ip: IP expression string.
        expand_network: Whether to expand CIDR networks/interfaces into
            individual host IP strings rather than returning the single
            network string. Defaults to ``True``.

    Returns:
        A sequence (``list`` or ``tuple``) of IP address strings, or ``[]`` if
        ``ip`` cannot be parsed.

    Examples:
        >>> ip_to_seq('10.0.0.1-3')
        ['10.0.0.1', '10.0.0.2', '10.0.0.3']
        >>> ip_to_seq('10.0.0.0/30')
        ('10.0.0.1', '10.0.0.2')
    """
    if is_ip(ip):
        return [ip]
    elif is_network(ip):
        if not expand_network:
            return [str(ip)]
        return pipe(ip_network(ip).hosts(), map(str), tuple) # type: ignore
    elif is_interface(ip):
        if not expand_network:
            return [str(ip_interface(ip).network)]
        return pipe(
            ip_interface(ip).network.hosts(), 
            map(str), 
            tuple,
        ) # type: ignore
    elif is_comma_sep_ip(ip):
        return ip.split(',')
    elif is_ip_range(ip):
        base, last = ip.split('-')
        base = ip_address(base)
        last = int(last)
        first = int(str(base).split('.')[-1])
        return [str(ip_address(int(base) + i))
                for i in range(last - first + 1)]
    else:
        log.error(f'Unknown/unparsable ip value: {repr(ip)}')
        return []

def ip_tuple(ip):
    """Splits an IPv4 address string into a tuple of integer octets.

    Args:
        ip: Dotted IPv4 address string (or object whose ``str()`` is dotted).

    Returns:
        A tuple of integers corresponding to each dot-separated octet.

    Examples:
        >>> ip_tuple('192.168.1.10')
        (192, 168, 1, 10)
    """
    return pipe(str(ip).split('.'), map(int), tuple)

def normalize_ip_element(ip: str):
    match strip()(strip_comments(ip)):
        case interface if is_interface(ip):
            return ip_interface(interface).network.network_address
        case address if is_ip(ip):
            return ip_address(ip)
        case unknown:
            raise TypeError(f'Cannot normalize IP element: {unknown}')
        

def sortips(ips):
    """Sorts an iterable of IP address or interface strings numerically.

    Uses ``normalize_ip_element`` as the sort key. Also exported under the
    alias ``sort_ips``.

    Args:
        ips: Iterable of IP address or interface strings.

    Returns:
        A sorted list of the input IP strings.

    Examples:
        >>> sortips(['10.0.0.10', '10.0.0.2', '10.0.0.1'])
        ['10.0.0.1', '10.0.0.2', '10.0.0.10']
    """
    return sort_by(normalize_ip_element, ips)

sort_ips = sortips

def get_ips_from_file(path):
    """Extracts all IPv4 addresses found in the file at ``path``.

    Reads ``path`` via ``Path(path).read_text()`` and delegates to
    ``get_ips_from_content``.

    Args:
        path: File path (``str`` or ``Path``) to scan for IPv4 addresses.

    Returns:
        A tuple of extracted IPv4 address strings.

    Examples:
        >>> import tempfile
        >>> with tempfile.TemporaryDirectory() as temp:
        ...     p = Path(temp) / 'hosts.txt'
        ...     _ = p.write_text('10.0.0.1 # gw\\n10.0.0.2\\n')
        ...     get_ips_from_file(p)
        ('10.0.0.1', '10.0.0.2')
    """
    return get_ips_from_content(Path(path).read_text())

def get_ips_from_content(content):
    """Extracts all IPv4 addresses from a multi-line string.

    Also exported under the alias ``get_ips_from_str``.

    Args:
        content: Text content containing IPv4 addresses (comments ignored).

    Returns:
        A tuple of extracted IPv4 address strings.

    Examples:
        >>> get_ips_from_content('10.0.0.1 # comment\\n10.0.0.2')
        ('10.0.0.1', '10.0.0.2')
    """
    return get_ips_from_lines(content.splitlines())
get_ips_from_str = get_ips_from_content

def get_ips_from_lines(lines):
    """Extracts all IPv4 addresses from an iterable of lines.

    Strips ``#`` comments and blank lines, then collects all matches of
    ``ip_re``.

    Args:
        lines: Iterable of text lines (or byte/string objects convertible via
            ``to_str``).

    Returns:
        A tuple of extracted IPv4 address strings.

    Examples:
        >>> get_ips_from_lines(['# 1.1.1.1', 'host 10.0.0.1 and 10.0.0.2'])
        ('10.0.0.1', '10.0.0.2')
    """
    return pipe(
        lines,
        map(to_str),
        strip_comments,
        filter(strip()),
        mapcat(ip_re.findall),
        # filter(is_ip),
        # mapcat(ip_to_seq),
        tuple,
    )

def get_networks_from_file(path):
    """Extracts valid CIDR network lines from the file at ``path``.

    Expands ``~`` in ``path`` and delegates to ``get_networks_from_content``.

    Args:
        path: File path (``str`` or ``Path``) containing one CIDR network per
            line.

    Returns:
        A tuple of valid CIDR network strings.

    Examples:
        >>> import tempfile
        >>> with tempfile.TemporaryDirectory() as temp:
        ...     p = Path(temp) / 'nets.txt'
        ...     _ = p.write_text('10.0.0.0/24\\ninvalid\\n192.168.1.0/24\\n')
        ...     get_networks_from_file(p)
        ('10.0.0.0/24', '192.168.1.0/24')
    """
    return get_networks_from_content(Path(path).expanduser().read_text())

def get_networks_from_content(content):
    """Extracts valid CIDR network lines from a multi-line string.

    Args:
        content: Text content with candidate CIDR networks on separate lines.

    Returns:
        A tuple of valid CIDR network strings.

    Examples:
        >>> get_networks_from_content('10.0.0.0/24\\nbad\\n10.0.1.0/24')
        ('10.0.0.0/24', '10.0.1.0/24')
    """
    return get_networks_from_lines(content.splitlines())

def get_networks_from_lines(lines):
    """Filters an iterable of lines down to valid CIDR network strings.

    Strips ``#`` comments and empty lines, keeping lines that pass
    ``is_network``.

    Args:
        lines: Iterable of text lines.

    Returns:
        A tuple of valid CIDR network strings.

    Examples:
        >>> get_networks_from_lines(['10.0.0.0/24', '10.0.0.1/24', '# skip'])
        ('10.0.0.0/24',)
    """
    return pipe(
        lines,
        map(to_str),
        strip_comments,
        filter(strip()),
        filter(is_network),
        tuple,
    )

@curry
def in_ip_range(ip0, ip1, ip):
    """Checks whether ``ip`` falls within ``[ip0, ip1]`` inclusive (curried).

    Args:
        ip0: Inclusive lower-bound IP address string.
        ip1: Inclusive upper-bound IP address string.
        ip: Candidate IP address string to test.

    Returns:
        ``True`` if ``ip_address(ip0) <= ip_address(ip) <= ip_address(ip1)``,
        otherwise ``False``.

    Examples:
        >>> in_ip_range('10.0.0.1', '10.0.0.5', '10.0.0.3')
        True
        >>> in_ip_range('10.0.0.1', '10.0.0.5', '10.0.0.9')
        False
    """
    start = int(ip_address(ip0))
    stop = int(ip_address(ip1))
    return int(ip_address(ip)) in range(start, stop + 1)

def zpad(ip):
    """Zero-pads each octet of an IPv4 address string to 3 digits.

    Args:
        ip: Dotted IPv4 address string.

    Returns:
        Zero-padded IPv4 string (for example, ``'001.002.003.004'``).

    Examples:
        >>> zpad('1.2.3.4')
        '001.002.003.004'
    """
    return '.'.join(s.zfill(3) for s in str(ip).strip().split('.'))

def unzpad(ip):
    """Removes zero-padding from each octet of an IPv4 address string.

    Args:
        ip: Zero-padded dotted IPv4 address string.

    Returns:
        Canonical IPv4 string without leading zeros in octets.

    Examples:
        >>> unzpad('001.002.003.004')
        '1.2.3.4'
    """
    return pipe(ip.split('.'), map(int), map(str), '.'.join)

def free_port():
    """Finds and returns an available ephemeral TCP port on the local host.

    Binds a temporary IPv4 TCP socket to port ``0``, reads the OS-assigned port
    number, and closes the socket.

    Args:
        None.

    Returns:
        An available integer TCP port number.

    Examples:
        >>> port = free_port()
        >>> isinstance(port, int) and 0 < port < 65536
        True
    """
    # https://stackoverflow.com/a/45690594/11483229
    with contextlib.closing(
        socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    ) as s:
        s.bind(('', 0))
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        return s.getsockname()[1]

