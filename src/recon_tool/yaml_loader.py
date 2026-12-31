"""Safe YAML loading helper preferring LibYAML's CSafeLoader when available."""

from __future__ import annotations

from typing import Any

import yaml

try:
    from yaml import CSafeLoader as _SafeLoader
except ImportError:  # pragma: no cover
    from yaml import SafeLoader as _SafeLoader

__all__ = ["yaml_safe_load"]


def yaml_safe_load(stream: str | bytes) -> Any:
    """Parse YAML safely using ``CSafeLoader`` when available, else ``SafeLoader``."""
    return yaml.load(stream, Loader=_SafeLoader)
