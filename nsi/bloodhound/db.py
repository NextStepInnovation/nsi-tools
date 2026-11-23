import pprint
from pathlib import Path
import re
import typing as T

from sqlalchemy import (
    ForeignKey, create_engine, Table, Column, String, Integer, Float,
    Exists, BooleanClauseList,
)
from sqlalchemy.engine import Engine
from sqlalchemy.orm import (
    declarative_base, relationship, Session,
)
import bloodhound_networkx as bnx

from .. import logging
from ..toolz import (
    pipe, vmap, merge, ensure_paths, get, filter, map, vfilter,
    take, mapcat, do, newer, first, maybe_first, groupby, deref, valmap,
    igrep, is_str, is_seq, curry, complement, strip, get_ips_from_lines,
    reduce
)
from ..types import RegexList

# from .types import (
# )
# from . import types
# from .types import (
#     TagName, TagList, Ip, IpList, RegexList,
# )

log = logging.new_log(__name__)

@ensure_paths
def get_db_path(json_path: Path) -> Path:
    return json_path.parent / f'{json_path.stem}.db'

@ensure_paths
def get_engine(json_path: Path, echo=False, future=True, **engine_kw) -> Engine:
    path = get_db_path(json_path)
    return create_engine(
        f'sqlite+pysqlite:///{path}', 
        echo=echo, 
        future=future,
        **engine_kw
    )

@ensure_paths
def get_session(json_path: Path, session_kw=None, engine_kw=None) -> Session:
    engine = get_engine(json_path, **(engine_kw or {}))
    return Session(engine, **(session_kw or {}))

def join_regexes(regexes: RegexList):
    return pipe(
        regexes,
        map(re.escape),
        '|'.join,
        lambda s: f'({s})'
    )

Base = declarative_base()

class BloodhoundData:
    typed_dict = None
    repr_keys = ()
    ingest_keys = ()
    output_default = None

    def __repr__(self):
        attrs_str = pipe(
            self.repr_keys,
            map(lambda k: k(self) if callable(k) else (k, getattr(self, k))),
            vfilter(lambda k, v: bool(v)),
            vmap(lambda k, v: f'{k}={v}'),
            ', '.join,
        )
        return f'{self.typed_dict.__name__}({attrs_str})'

    @classmethod
    def from_dict(cls, data: dict):
        self = cls()

        data = merge(data, self.prepare(data))

        for key in self.ingest_keys:
            setattr(self, key, data.get(key, ''))

        self.ingest(data)
        return self

    def to_dict(self):
        data = merge(self.output_default or {})
        output_keys = tuple(data) or self.ingest_keys

        for key in output_keys:
            data[key] = getattr(self, key)

        return merge(data, self.output_dict(data))

    def output_dict(self, data: dict):
        return data

    def prepare(self, data: dict) -> dict:
        return {}

    def ingest(self, data: dict):
        pass

# class UserData(Base, BloodhoundData):
#     typed_dict = bnx.types.UserData
#     repr_keys = (
#         'name', 'domain', 'enabled', 'sid',
#     )
#     ingest_keys = (

#     )

#     name: str
#     domain: str
#     domainsid: str
#     distinguishedname: str
#     unconstraineddelegation: bool
#     trustedtoauth: bool
#     passwordnotreqd: bool
#     enabled: bool
#     lastlogon: int
#     lastlogontimestamp: int
#     pwdlastset: int
#     dontreqpreauth: bool
#     pwdneverexpires: bool
#     sensitive: bool
#     serviceprincipalnames: str
#     hasspn: bool
#     displayname: str
#     email: str
#     title: str
#     homedirectory: str
#     description: str
#     userpassword: str
#     admincount: bool
#     sidhistory: str
#     whencreated: int
#     unixpassword: str
#     unicodepassword: str
#     logonscript: str
#     samaccountname: str
#     sfupassword: str

