"""Unit tests for the Scan Lifecycle State Machine."""

import pytest

from app.core.errors import InvalidStateTransitionError
from app.core.state_machine import (
    ScanState,
    can_transition,
    is_terminal_state,
    validate_transition,
)


def test_allowed_lifecycle_transitions():
    """Verify standard happy-path lifecycle transitions."""
    assert can_transition(ScanState.RECEIVED, ScanState.VALIDATING) is True
    assert can_transition(ScanState.VALIDATING, ScanState.QUEUED) is True
    assert can_transition(ScanState.QUEUED, ScanState.SCANNING) is True
    assert can_transition(ScanState.SCANNING, ScanState.CLEAN) is True
    assert can_transition(ScanState.SCANNING, ScanState.MALICIOUS) is True
    assert can_transition(ScanState.SCANNING, ScanState.SUSPICIOUS) is True


def test_fail_closed_transitions():
    """Ensure any active processing state can transition to ERROR."""
    assert can_transition(ScanState.RECEIVED, ScanState.ERROR) is True
    assert can_transition(ScanState.VALIDATING, ScanState.ERROR) is True
    assert can_transition(ScanState.QUEUED, ScanState.ERROR) is True
    assert can_transition(ScanState.SCANNING, ScanState.ERROR) is True


def test_disallowed_transitions():
    """Verify illegal transitions are rejected."""
    # Cannot jump straight from RECEIVED to CLEAN
    assert can_transition(ScanState.RECEIVED, ScanState.CLEAN) is False
    # Cannot jump straight from VALIDATING to MALICIOUS
    assert can_transition(ScanState.VALIDATING, ScanState.MALICIOUS) is False
    # Cannot jump from QUEUED to CLEAN
    assert can_transition(ScanState.QUEUED, ScanState.CLEAN) is False


def test_terminal_states_cannot_transition():
    """Verify terminal states (CLEAN, MALICIOUS, ERROR, REJECTED) cannot transition further."""
    terminal_states = [
        ScanState.CLEAN,
        ScanState.MALICIOUS,
        ScanState.SUSPICIOUS,
        ScanState.REJECTED,
        ScanState.ERROR,
    ]

    for state in terminal_states:
        assert is_terminal_state(state) is True
        for target in ScanState:
            assert can_transition(state, target) is False


def test_validate_transition_raises_on_invalid():
    """Verify validate_transition raises InvalidStateTransitionError on illegal attempt."""
    with pytest.raises(InvalidStateTransitionError) as exc_info:
        validate_transition(ScanState.RECEIVED, ScanState.CLEAN)

    assert exc_info.value.code == "INVALID_STATE_TRANSITION"
    assert "RECEIVED" in str(exc_info.value)
    assert "CLEAN" in str(exc_info.value)
