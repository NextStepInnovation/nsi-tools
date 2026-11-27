import re
import typing as T
import pprint

from .toolz import (
    concat,
    curry,
    groupdicts_from_regexes,
    ip_tuple,
    map,
    pipe,
    replace_key,
    sort_by,
)
from . import logging
from . import shell
from . import parallel

log = logging.new_log(__name__)

host_regexes = [
    re.compile(
        r'^(?P<revip>\d+\.\d+\.\d+\.\d+)\.in-addr\.arpa domain name'
        r' pointer (?P<name>\S+?)\.$'
    ),
    re.compile(
        fr'^(?P<name>\S+?) has address (?P<ip>\d+\.\d+\.\d+\.\d+)$'
    ),
]

def revip_to_ip(revip):
    return pipe(
        revip.split('.'),
        reversed,
        '.'.join
    )

@curry
def resolve_host(ip, *, dns_server=None,
                 getoutput=shell.getoutput):
    """Resolves a hostname or IP address using the DNS host command.

    Executes the system `host` command to perform forward or reverse DNS
    lookups, parses the output using regular expressions, and returns an
    iterator of dictionaries containing the parsed hostname and IP address.

    Because this is a curried function, it can be partially
    evaluated with keyword arguments (such as `dns_server` or `getoutput`)
    before passing the target `ip`.

    Args:
        ip (str): The IP address (for reverse DNS lookups) or hostname (for
            forward DNS lookups) to resolve.
        dns_server (Optional[str]): The IP address or hostname of an optional
            DNS server to query. Defaults to None (uses system DNS).
        getoutput (Callable[[str], str]): Callable used to execute shell commands
            and return standard output. Defaults to `shell.getoutput`.

    Returns:
        Iterator[dict]: An iterator yielding dictionaries representing matched DNS
        records. Each dictionary contains:
            * 'name' (str): The resolved or queried hostname.
            * 'ip' (str): The resolved or queried IP address.
            * '__match__' (re.Match): The regex match object from parsing the output.

    Examples:
        Resolve a hostname (forward DNS lookup):

        >>> list(resolve_host('example.com'))  # doctest: +SKIP
        [{'name': 'example.com', 'ip': '93.184.216.34', '__match__': <re.Match ...>}]

        Perform a reverse DNS lookup on an IP address:

        >>> list(resolve_host('192.168.1.1'))  # doctest: +SKIP
        [{'name': 'gateway.local', 'ip': '192.168.1.1', '__match__': <re.Match ...>}]

        Resolve a host using a specific DNS server:

        >>> list(resolve_host('example.com', dns_server='8.8.8.8'))  # doctest: +SKIP
        [{'name': 'example.com', 'ip': '93.184.216.34', '__match__': <re.Match ...>}]

        Use partial application (currying) to create a reusable resolver:

        >>> resolver = resolve_host(dns_server='1.1.1.1')
        >>> list(resolver('cloudflare.com'))  # doctest: +SKIP
        [{'name': 'cloudflare.com', 'ip': '104.16.132.229', '__match__': <re.Match ...>}]
    """
    def get_ip(d):
        if 'revip' in d:
            return replace_key(
                'revip', 'ip', lambda d: revip_to_ip(d['revip']), d
            )
        return d
    server = f' {dns_server}' if dns_server else ''
    command = f'host {ip}{server}'
    log.debug(f'Command: {command}')
    return pipe(
        getoutput(command).splitlines(),
        groupdicts_from_regexes(host_regexes, keep_match=True),
        map(get_ip),
    )

@curry
def resolve_hosts(hosts: T.Iterable[str], *,
                  dns_server: T.Optional[str]=None,
                  getoutput=shell.getoutput, max_workers=5):
    """Resolves multiple hostnames or IP addresses concurrently using threads.

    Executes `resolve_host` across an iterable of hosts or IP addresses in parallel
    using a thread pool, flattening the resulting records into a single tuple.

    Because this is a curried function, it can be partially
    evaluated with configuration arguments (such as `dns_server` or `max_workers`)
    before passing the `hosts` collection.

    Args:
        hosts (Iterable[str]): An iterable of hostnames (for forward lookups) or
            IP addresses (for reverse lookups) to resolve.
        dns_server (Optional[str]): The IP address or hostname of an optional
            DNS server to query. Defaults to None (uses system DNS).
        getoutput (Callable[[str], str]): Callable used to execute shell commands
            and return standard output. Defaults to `shell.getoutput`.
        max_workers (int): Maximum number of worker threads to use for parallel
            DNS resolution. Defaults to 5.

    Returns:
        tuple[dict, ...]: A tuple of dictionaries representing matched DNS records.
        Each dictionary contains:
            * 'name' (str): The resolved or queried hostname.
            * 'ip' (str): The resolved or queried IP address.
            * '__match__' (re.Match): The regex match object from parsing the output.

    Examples:
        Resolve multiple hosts concurrently:

        >>> resolve_hosts(['example.com', '192.168.1.1'])  # doctest: +SKIP
        ({'name': 'example.com', 'ip': '93.184.216.34', '__match__': <re.Match ...>}, {'name': 'gateway.local', 'ip': '192.168.1.1', '__match__': <re.Match ...>})

        Use a custom DNS server and increase worker pool size:

        >>> resolve_hosts(['example.com', 'google.com'], dns_server='8.8.8.8', max_workers=10)  # doctest: +SKIP
        (...)

        Use currying to preconfigure a batch resolver:

        >>> resolver = resolve_hosts(dns_server='1.1.1.1', max_workers=8)
        >>> resolver(['cloudflare.com', 'example.com'])  # doctest: +SKIP
        (...)
    """
    return pipe(
        hosts,
        parallel.thread_map(
            resolve_host(getoutput=getoutput, dns_server=dns_server), 
            max_workers=max_workers
        ),
        concat,
        tuple,
    )

def sort_dns_hostnames(hostnames):
    """Sorts DNS record dictionaries in ascending numerical order by IP address.

    Splits the dotted-quad IPv4 address in each dictionary's `'ip'` field into
    integer octets using `ip_tuple` so addresses are sorted numerically rather
    than lexicographically.

    Args:
        hostnames (Iterable[dict]): An iterable of dictionaries where each item
            contains an `'ip'` key with a dotted-quad IPv4 address string.

    Returns:
        list[dict]: A new list of the dictionaries sorted by their IPv4 address.

    Examples:
        Sort a list of DNS records by IP:

        >>> records = [
        ...     {'name': 'b.example.com', 'ip': '10.0.0.12'},
        ...     {'name': 'a.example.com', 'ip': '10.0.0.2'},
        ...     {'name': 'c.example.com', 'ip': '192.168.1.1'},
        ... ]
        >>> sort_dns_hostnames(records)
        [{'name': 'a.example.com', 'ip': '10.0.0.2'}, {'name': 'b.example.com', 'ip': '10.0.0.12'}, {'name': 'c.example.com', 'ip': '192.168.1.1'}]
    """
    return pipe(
        hostnames,
        sort_by(lambda d: ip_tuple(d['ip'])),
    )

