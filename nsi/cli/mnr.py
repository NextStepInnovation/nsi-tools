from pathlib import Path
import typing as T
import re
import pprint
from ipaddress import ip_address, ip_network, ip_interface, IPv4Address
import shutil
import os
import ctypes

import click

import nsi
import nsi.logging
import nsi.mnr
from nsi.toolz import *

from .common import (
    loglevel,
)

log = nsi.logging.new_log(__name__)


def is_root() -> bool:
    if os.name == 'nt':  # Windows
        return ctypes.windll.shell32.IsUserAnAdmin()
    else:  # Unix/Linux/macOS
        return os.geteuid() == 0

@click.group(
    help = '''
        
    '''
)
@loglevel
def mnr(loglevel):
    nsi.logging.setup_logging(loglevel)

@mnr.command(
    help='''
    
    '''
)
@click.option(
    '-i', '--input-dir', type=click.Path(exists=True, file_okay=False),
    default='.', help='''
    Path to report directory, will use the current directory if not provided.
    ''',
)
@click.option(
    '-o', '--output-dir', type=click.Path(exists=True, file_okay=False),
    help='''
    Path to store outputted report files. If not provided, will place it in the
    current directory in a directory using the client's short name.
    ''',
)
def full_report(site_path: str, input_dir: str, output_dir: str):
    pass


@mnr.command(
    help='''
    Run the MNR listener server.
    '''
)
def serve_listener():
    try:
        log.info(
            'Starting up MNR listener'
        )
        nsi.mnr.server.serve_mnr_listener()
    except KeyboardInterrupt:
        log.info(
            'Aborting...'
        )

