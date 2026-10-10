from enum import StrEnum
from typing import Final

from app.core.errors import InvalidStateTransitionError


class ScanState(StrEnum):
    """Formal states for a file scan lifecycle."""

    RECEIVED = "RECEIVED"
    VALIDATING = "VALIDATING"
    QUEUED = "QUEUED"
    SCANNING = "SCANNING"
    CLEAN = "CLEAN"
    MALICIOUS = "MALICIOUS"
    SUSPICIOUS = "SUSPICIOUS"
    REJECTED = "REJECTED"
    ERROR = "ERROR"


# Explicit valid transitions matrix
ALLOWED_TRANSITIONS: Final[dict[ScanState, set[ScanState]]] = {
    ScanState.RECEIVED: {
        ScanState.VALIDATING,
        ScanState.REJECTED,
        ScanState.ERROR,
    },
    ScanState.VALIDATING: {
        ScanState.QUEUED,
        ScanState.REJECTED,
        ScanState.ERROR,
    },
    ScanState.QUEUED: {
        ScanState.SCANNING,
        ScanState.ERROR,
    },
    ScanState.SCANNING: {
        ScanState.CLEAN,
        ScanState.MALICIOUS,
        ScanState.SUSPICIOUS,
        ScanState.ERROR,
    },
    # Terminal states have empty transition sets
    ScanState.CLEAN: set(),
    ScanState.MALICIOUS: set(),
    ScanState.SUSPICIOUS: set(),
    ScanState.REJECTED: set(),
    ScanState.ERROR: set(),
}

TERMINAL_STATES: Final[set[ScanState]] = {
    ScanState.CLEAN,
    ScanState.MALICIOUS,
    ScanState.SUSPICIOUS,
    ScanState.REJECTED,
    ScanState.ERROR,
}


def can_transition(current: ScanState | str, target: ScanState | str) -> bool:
    """Check if state transition is legally allowed under state machine rules."""
    try:
        curr_enum = ScanState(current)
        target_enum = ScanState(target)
    except ValueError:
        return False

    return target_enum in ALLOWED_TRANSITIONS.get(curr_enum, set())


def validate_transition(current: ScanState | str, target: ScanState | str) -> ScanState:
    """
    Validate and return the target state if transition is permitted.
    Raises InvalidStateTransitionError if the transition is prohibited.
    """
    try:
        curr_enum = ScanState(current)
        target_enum = ScanState(target)
    except ValueError as e:
        raise InvalidStateTransitionError(str(current), str(target)) from e

    if not can_transition(curr_enum, target_enum):
        raise InvalidStateTransitionError(curr_enum.value, target_enum.value)

    return target_enum


def is_terminal_state(state: ScanState | str) -> bool:
    """Return True if state is a final terminal state."""
    try:
        return ScanState(state) in TERMINAL_STATES
    except ValueError:
        return False
