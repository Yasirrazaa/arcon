"""Compatibility bridge to the proven AgentBeats defender modules.

These modules have been physically extracted to packages/archon_core/defenses/.
This module acts as a backwards-compatible alias for existing imports.
"""

from __future__ import annotations

from archon_core.defenses import execution_modes
from archon_core.defenses import normalization
from archon_core.defenses import output_guardrails
from archon_core.defenses import pyrit_defense
from archon_core.defenses import segmenter
from archon_core.defenses import threat_classifier

__all__ = [
    "normalization",
    "threat_classifier",
    "segmenter",
    "execution_modes",
    "output_guardrails",
    "pyrit_defense",
]
