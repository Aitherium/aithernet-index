"""awindex: the AitherNet Index as a library and CLI."""

__version__ = "0.3.0"

from .netindex import TIERS, Index, Record, load, normalize_name, trust, validate

__all__ = [
    "TIERS",
    "Index",
    "Record",
    "__version__",
    "load",
    "normalize_name",
    "trust",
    "validate",
]
