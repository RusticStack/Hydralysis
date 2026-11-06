"""Where the Python fallback finds the files the host embeds: `native/hydralysis-mcp/resources` and `skills` in a checkout, the copy
`tools/build_native.py` puts in `hydralysis/resources` in a wheel. This module goes with the fallback; the files stay."""

from __future__ import annotations

from pathlib import Path

_PACKAGE = Path(__file__).resolve().parent
_CHECKOUT = _PACKAGE.parents[1]
_IN_CHECKOUT = (_CHECKOUT / "native" / "hydralysis-mcp" / "resources").is_dir()

DIRECTORY = _CHECKOUT / "native" / "hydralysis-mcp" / "resources" if _IN_CHECKOUT else _PACKAGE / "resources"
SCRIPTS = DIRECTORY / "scripts"
TRACE_SCHEMA = DIRECTORY / "trace_schema"
BASELINE = DIRECTORY / "profiles" / "baseline_fixtures.toml"
SKILLS = _CHECKOUT / "skills" if _IN_CHECKOUT else _PACKAGE / "resources" / "skills"
