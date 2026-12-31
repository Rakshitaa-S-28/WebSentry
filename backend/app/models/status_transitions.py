"""Assessment lifecycle state machine with user vs. scanner separation.

Security rule (Part D):
- External API callers (users) may ONLY request ``cancelled`` on a queued or
  running assessment. They must NOT mark assessments as ``running``,
  ``completed``, or ``failed`` directly — doing so would let a client forge
  fake scan completions.
- Internal scanner orchestrators (Phase 6) will invoke the separate internal
  transition helper when real engines actually execute.
"""

from __future__ import annotations

from app.models.enums import AssessmentStatus

ALLOWED_STATUS_TRANSITIONS: dict[AssessmentStatus, frozenset[AssessmentStatus]] = {
    AssessmentStatus.QUEUED: frozenset(
        {AssessmentStatus.RUNNING, AssessmentStatus.CANCELLED}
    ),
    AssessmentStatus.RUNNING: frozenset(
        {
            AssessmentStatus.COMPLETED,
            AssessmentStatus.FAILED,
            AssessmentStatus.CANCELLED,
        }
    ),
    AssessmentStatus.COMPLETED: frozenset(),
    AssessmentStatus.FAILED: frozenset(),
    AssessmentStatus.CANCELLED: frozenset(),
}

# Only cancellation is permitted through user-facing HTTP requests.
USER_ALLOWED_TARGET_STATUSES: frozenset[AssessmentStatus] = frozenset(
    {AssessmentStatus.CANCELLED}
)

# Execution lifecycle states reserved strictly for internal scanner orchestration.
SCANNER_CONTROLLED_STATUSES: frozenset[AssessmentStatus] = frozenset(
    {
        AssessmentStatus.RUNNING,
        AssessmentStatus.COMPLETED,
        AssessmentStatus.FAILED,
    }
)

TERMINAL_STATUSES: frozenset[AssessmentStatus] = frozenset(
    {
        AssessmentStatus.COMPLETED,
        AssessmentStatus.FAILED,
        AssessmentStatus.CANCELLED,
    }
)


class InvalidStatusTransitionError(ValueError):
    """Raised when an assessment attempts a disallowed lifecycle transition."""


class ForbiddenStatusTransitionError(PermissionError):
    """Raised when a client attempts a scanner-controlled status transition."""


def validate_status_transition(
    current: AssessmentStatus,
    target: AssessmentStatus,
) -> None:
    """Validate transitioning an assessment from ``current`` to ``target``."""
    allowed = ALLOWED_STATUS_TRANSITIONS.get(current, frozenset())
    if target not in allowed:
        allowed_labels = (
            ", ".join(sorted(status.value for status in allowed))
            if allowed
            else "none (terminal state)"
        )
        raise InvalidStatusTransitionError(
            f"Cannot transition assessment status from '{current.value}' "
            f"to '{target.value}'. Allowed next states: {allowed_labels}."
        )


def validate_user_status_request(target: AssessmentStatus) -> None:
    """Ensure an external API caller cannot spoof scanner-controlled statuses."""
    if target not in USER_ALLOWED_TARGET_STATUSES:
        raise ForbiddenStatusTransitionError(
            f"Clients cannot set assessment status to '{target.value}'. "
            "Execution states (running, completed, failed) are reserved for "
            "internal scanner orchestration. Clients may only request 'cancelled'."
        )
