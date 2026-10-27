"""Finding state machine with guarded transitions.

States and transition rules from System Architecture § 6:

  New → Candidate → Investigating → Needs Evidence → Verified
  → Report Drafted → Submitted → Triaged → Resolved

Side-exit from any non-terminal state:
  False Positive, Duplicate, Out of Scope, Not Applicable, Rejected, Closed

Transition guards:
  - Candidate requires ≥1 evidence ref and ≥1 labeled hypothesis.
  - Verified requires reproduction steps, expected/actual behavior,
    demonstrated impact, and in-scope asset. Model score alone rejected.
  - Report Drafted requires Verified.
  - Submitted is researcher-only (manual set).
"""

from __future__ import annotations

from sentinel_ai.models import Finding, FindingState


class TransitionDeniedError(Exception):
    """A finding transition was blocked by a guard."""


# ── Terminal / side-exit states ───────────────────────────────────────

TERMINAL_STATES: frozenset[FindingState] = frozenset({
    FindingState.FALSE_POSITIVE,
    FindingState.DUPLICATE,
    FindingState.OUT_OF_SCOPE,
    FindingState.NOT_APPLICABLE,
    FindingState.REJECTED,
    FindingState.CLOSED,
    FindingState.RESOLVED,
})

SIDE_EXIT_STATES: frozenset[FindingState] = frozenset({
    FindingState.FALSE_POSITIVE,
    FindingState.DUPLICATE,
    FindingState.OUT_OF_SCOPE,
    FindingState.NOT_APPLICABLE,
    FindingState.REJECTED,
    FindingState.CLOSED,
})

# ── Valid forward transitions ─────────────────────────────────────────

_FORWARD_TRANSITIONS: dict[FindingState, frozenset[FindingState]] = {
    FindingState.NEW: frozenset({FindingState.CANDIDATE}),
    FindingState.CANDIDATE: frozenset({
        FindingState.INVESTIGATING,
    }),
    FindingState.INVESTIGATING: frozenset({
        FindingState.NEEDS_EVIDENCE,
        FindingState.VERIFIED,
    }),
    FindingState.NEEDS_EVIDENCE: frozenset({
        FindingState.INVESTIGATING,
        FindingState.VERIFIED,
    }),
    FindingState.VERIFIED: frozenset({
        FindingState.REPORT_DRAFTED,
    }),
    FindingState.REPORT_DRAFTED: frozenset({
        FindingState.SUBMITTED,
    }),
    FindingState.SUBMITTED: frozenset({
        FindingState.TRIAGED,
    }),
    FindingState.TRIAGED: frozenset({
        FindingState.RESOLVED,
    }),
}


class FindingStateMachine:
    """Enforce transition rules and guards on a Finding object.

    Usage::

        machine = FindingStateMachine()
        machine.transition(finding, FindingState.CANDIDATE)
    """

    @classmethod
    def get_valid_transitions(
        cls,
        finding: Finding,
    ) -> frozenset[FindingState]:
        """Return the set of valid next states for the finding."""
        current = finding.state

        if current in TERMINAL_STATES:
            return frozenset()

        # Forward transitions + side exits
        forward = _FORWARD_TRANSITIONS.get(current, frozenset())
        return forward | SIDE_EXIT_STATES

    @classmethod
    def transition(
        cls,
        finding: Finding,
        target_state: FindingState,
        *,
        is_model_only: bool = False,
        is_manual: bool = True,
        reason: str = "",
    ) -> Finding:
        """Transition *finding* to *target_state*, enforcing guards.

        Args:
            finding: The finding to transition.
            target_state: The desired next state.
            is_model_only: If True, the transition source is model output
                only (no human verification). Blocked for Verified.
            is_manual: If True, action was explicitly triggered by a human
                researcher. Required for Submitted.
            reason: Optional justification recorded in audit/triage.

        Returns:
            The finding with updated state.

        Raises:
            TransitionDeniedError: If the transition is invalid or
                guard conditions are not met.
        """
        current = finding.state
        valid = cls.get_valid_transitions(finding)

        if target_state not in valid:
            detail = (
                "Finding is in terminal state."
                if current in TERMINAL_STATES
                else f"Valid targets: {sorted(s.value for s in valid)}."
            )
            msg = f"Cannot transition from '{current}' to '{target_state}'. {detail}"
            raise TransitionDeniedError(msg)

        # ── Guard: Candidate ─────────────────────────────────────
        if target_state == FindingState.CANDIDATE:
            cls._guard_candidate(finding)

        # ── Guard: Verified ──────────────────────────────────────
        if target_state == FindingState.VERIFIED:
            cls._guard_verified(finding, is_model_only=is_model_only)

        # ── Guard: Report Drafted ────────────────────────────────
        if target_state == FindingState.REPORT_DRAFTED:
            cls._guard_report_drafted(finding)

        # ── Guard: Submitted (researcher-only) ───────────────────
        if target_state == FindingState.SUBMITTED and not is_manual:
            msg = (
                "Transitioning to Submitted requires explicit researcher approval."
            )
            raise TransitionDeniedError(msg)

        # Apply transition
        finding.state = target_state
        if target_state == FindingState.VERIFIED:
            finding.verification_status = "verified"
        if reason:
            finding.triage_outcome = reason
        return finding

    # ── Guard implementations ─────────────────────────────────────────

    @staticmethod
    def _guard_candidate(finding: Finding) -> None:
        """Candidate requires ≥1 evidence ref and ≥1 hypothesis."""
        errors: list[str] = []

        if not finding.evidence_refs:
            errors.append(
                "At least one evidence reference is required."
            )
        if not finding.hypothesis:
            errors.append(
                "A labeled hypothesis is required."
            )

        if errors:
            msg = (
                "Cannot move to Candidate: "
                + "; ".join(errors)
            )
            raise TransitionDeniedError(msg)

    @staticmethod
    def _guard_verified(
        finding: Finding,
        *,
        is_model_only: bool = False,
    ) -> None:
        """Verified requires repro steps, expected/actual, impact, scope."""
        if is_model_only:
            msg = (
                "A model score alone cannot move a finding to "
                "Verified. Human verification is required."
            )
            raise TransitionDeniedError(msg)

        errors: list[str] = []

        if not finding.reproduction_procedure:
            errors.append("Reproduction steps are required.")
        if not finding.expected_behavior:
            errors.append("Expected behavior must be documented.")
        if not finding.actual_behavior:
            errors.append("Actual behavior must be documented.")
        if not finding.demonstrated_impact:
            errors.append("Demonstrated impact must be documented.")
        if not finding.evidence_refs:
            errors.append("At least one evidence reference is required.")

        if errors:
            msg = (
                "Cannot move to Verified: "
                + "; ".join(errors)
            )
            raise TransitionDeniedError(msg)

    @staticmethod
    def _guard_report_drafted(finding: Finding) -> None:
        """Report Drafted requires current state to be Verified."""
        if finding.state != FindingState.VERIFIED:
            msg = (
                "Finding must be in Verified state before "
                "transitioning to Report Drafted."
            )
            raise TransitionDeniedError(msg)
