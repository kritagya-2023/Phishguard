"""PhishGuard — ML-powered phishing URL detection with CTI enrichment."""

from .features import (
    CATEGORICAL_FEATURES,
    FEATURE_NAMES,
    extract_batch,
    extract_features,
)
from .urlutils import ParsedURL, parse_url

__version__ = "0.1.0"

__all__ = [
    "extract_features",
    "extract_batch",
    "parse_url",
    "ParsedURL",
    "FEATURE_NAMES",
    "CATEGORICAL_FEATURES",
    "__version__",
]
