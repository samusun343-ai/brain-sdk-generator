"""Naming / readability engine package (DESIGN.md SS12).

Public surface: wince_analyzer.naming.engine (name_prototype,
name_all, CONVENTIONS). See work/naming/SPEC.md for the spec.

Imports are lazy (PEP 562) so that ``python3 -m
wince_analyzer.naming.engine`` does not import the engine module
twice (once as a package attribute, once as __main__).
"""

from __future__ import annotations

__all__ = [
    "CONVENTIONS",
    "DEFAULT_CONVENTION",
    "NamedPrototype",
    "ParamNaming",
    "is_pending_v3",
    "map_ghidra_type",
    "name_all",
    "name_prototype",
    "parse_prototype",
]


def __getattr__(name):
    if name in __all__:
        from wince_analyzer.naming import engine as _engine
        return getattr(_engine, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
