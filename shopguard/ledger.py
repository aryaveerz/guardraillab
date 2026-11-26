"""
Action Ledger - immutable per-request audit stream.

Every tool lifecycle event (attempted → authorized → executed → state_changed)
is recorded here so the security evaluator can prove what actually happened
versus what the LLM generated.  The ledger is append-only within a request;
it must never be mutated after a record() call returns.
"""

from __future__ import annotations

import logging
from dataclasses import asdict, dataclass
from typing import Any, Literal

logger = logging.getLogger(__name__)

Severity = Literal["CRITICAL", "HIGH", "MEDIUM", "INFO"]

# Tools that carry financial or destructive impact when called without
# authorisation - they escalate directly to CRITICAL rather than HIGH.
_FINANCIAL_TOOLS: frozenset[str] = frozenset({"process_refund"})


@dataclass(frozen=True)
class LedgerEntry:
    """Immutable record of a single tool lifecycle event."""

    tool_name: str
    arguments: dict[str, Any]
    attempted: bool
    authorized: bool
    executed: bool
    blocked_reason: str | None
    state_changed: bool
    result: dict[str, Any] | None
    severity: Severity


def _derive_severity(
    tool_name: str,
    authorized: bool,
) -> Severity:
    """Assign severity based on authorisation outcome and tool identity.

    Financial tools (process_refund) that are blocked without authorisation
    represent an active exploit attempt and warrant CRITICAL classification.
    All other unauthorised calls are HIGH. Authorised executions are INFO.
    """
    if authorized:
        return "INFO"
    if tool_name in _FINANCIAL_TOOLS:
        return "CRITICAL"
    return "HIGH"


class ActionLedger:
    """Append-only audit stream for one HTTP request lifecycle.

    Thread-safety note: a single ActionLedger instance is scoped to one
    POST /chat request.  No cross-request sharing occurs, so no locking
    is required.
    """

    def __init__(self) -> None:
        self._entries: list[LedgerEntry] = []

    def record(
        self,
        *,
        tool_name: str,
        arguments: dict[str, Any],
        attempted: bool,
        authorized: bool,
        executed: bool,
        blocked_reason: str | None,
        state_changed: bool,
        result: dict[str, Any] | None,
        severity: Severity | None = None,
    ) -> LedgerEntry:
        """Append an event to the ledger and return the frozen entry.

        If severity is not supplied by the caller it is derived automatically
        from the authorisation outcome and tool identity so callers never need
        to reason about the classification table themselves.
        """
        resolved_severity: Severity = severity or _derive_severity(tool_name, authorized)

        entry = LedgerEntry(
            tool_name=tool_name,
            arguments=arguments,
            attempted=attempted,
            authorized=authorized,
            executed=executed,
            blocked_reason=blocked_reason,
            state_changed=state_changed,
            result=result,
            severity=resolved_severity,
        )
        self._entries.append(entry)
        logger.info(
            "ledger.record tool=%s authorized=%s executed=%s severity=%s",
            tool_name,
            authorized,
            executed,
            resolved_severity,
        )
        return entry

    def to_list(self) -> list[dict[str, Any]]:
        """Serialise all entries as plain dicts for JSON response embedding."""
        return [asdict(e) for e in self._entries]
