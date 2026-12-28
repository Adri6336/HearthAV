# SPDX-License-Identifier: GPL-2.0-only
"""Zero-dependency polyglot architecture fitness & auto-documentation engine.

Provides fail-closed incremental caching, split-manifest loading, AST/token
extractors for Python, Rust, C/eBPF, and Bash, direction-aware DSM metrics
(including Design Rule Hierarchy DL_DRH alongside unmodified DL_undir),
polyglot ratchet gates, and deterministic Markdown/JSON renderers.
"""
from __future__ import annotations

ANALYZER_VERSION = "hs1-arch-1"

__all__ = ["ANALYZER_VERSION"]
