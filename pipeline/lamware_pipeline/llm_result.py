# Copyright 2026 Christopher Shaiman
# SPDX-License-Identifier: Apache-2.0
"""One rule for "did this LLM stage fail": its own `error` OR its analysis's.

A stage section records a failure at two levels. The agentic path puts it on the
section (`llm_interpretation.error`); the single-shot paths (#590/#591) put a failed
model call at `llm_interpretation.analysis.error`. Reading only the top level is the
bug this module exists to stop repeating: run 4's driver reported six failed
interpretations as OK (#590), and db_ingest wrote `interpret_completed = true` for
an interpretation whose only model call failed (#821).

score_report.py keeps its own copy of the rule (it runs as a standalone script with
the system Python); pipeline/tests/test_llm_result.py holds the two to the same
verdicts.
"""
from __future__ import annotations

from typing import Any


def llm_stage_error(section: Any) -> str | None:
    """The stage's error at either level, or None if it has none."""
    if not isinstance(section, dict):
        return None
    err = section.get("error")
    analysis = section.get("analysis")
    if not err and isinstance(analysis, dict):
        err = analysis.get("error")
    return str(err) if err else None
