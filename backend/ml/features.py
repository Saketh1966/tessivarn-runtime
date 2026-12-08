"""Behavioral feature extraction for runtime anomaly detection."""

import math
import time
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field

import numpy as np

from backend.schemas.common import CLASSIFICATION_RANK, DataClassification

FEATURE_NAMES: list[str] = [
    "tool_call_frequency",
    "failed_auth_attempts",
    "distinct_resources_accessed",
    "sensitive_resource_frequency",
    "request_size_bytes",
    "execution_duration_ms",
    "repeated_tool_requests",
    "tool_sequence_entropy",
]


@dataclass
class SessionHistoryState:
    """Sliding behavioral state tracked per active session."""

    timestamps: deque[float] = field(default_factory=lambda: deque(maxlen=100))
    tools: deque[str] = field(default_factory=lambda: deque(maxlen=50))
    resources: set[str] = field(default_factory=set)
    failed_attempts: int = 0
    sensitive_calls: int = 0
    total_calls: int = 0
    durations_ms: deque[float] = field(default_factory=lambda: deque(maxlen=30))


def compute_sequence_entropy(tools: list[str]) -> float:
    """Compute normalized Shannon entropy of a recent tool call sequence."""
    if not tools:
        return 0.0
    counts = Counter(tools)
    total = len(tools)
    entropy = 0.0
    for count in counts.values():
        prob = count / total
        entropy -= prob * math.log2(prob)
    return round(entropy, 4)


def compute_max_consecutive_repeats(tools: list[str]) -> int:
    """Return the length of the longest trailing/current consecutive repeat of the last tool."""
    if not tools:
        return 0
    last = tools[-1]
    streak = 0
    for tool in reversed(tools):
        if tool == last:
            streak += 1
        else:
            break
    return streak


def extract_feature_vector(
    *,
    tool_call_frequency: float,
    failed_auth_attempts: int,
    distinct_resources_accessed: int,
    sensitive_resource_frequency: float,
    request_size_bytes: int,
    execution_duration_ms: float,
    repeated_tool_requests: int,
    tool_sequence_entropy: float,
) -> np.ndarray:
    """Build ordered 1D NumPy feature vector matching FEATURE_NAMES."""
    return np.array(
        [
            float(tool_call_frequency),
            float(failed_auth_attempts),
            float(distinct_resources_accessed),
            float(sensitive_resource_frequency),
            float(request_size_bytes),
            float(execution_duration_ms),
            float(repeated_tool_requests),
            float(tool_sequence_entropy),
        ],
        dtype=np.float64,
    )


class SessionBehaviorTracker:
    """Tracks per-session behavioral history for real-time feature extraction."""

    def __init__(self) -> None:
        self._sessions: dict[str, SessionHistoryState] = defaultdict(SessionHistoryState)

    def build_features(
        self,
        *,
        session_id: str,
        tool_name: str,
        resource_target: str,
        classification: DataClassification,
        request_size_bytes: int,
        estimated_duration_ms: float = 12.0,
        now: float | None = None,
    ) -> dict[str, float]:
        """Compute current feature dict for a proposed call without mutating finalized outcome."""
        state = self._sessions[session_id]
        ts = now if now is not None else time.monotonic()

        recent_ts = [t for t in state.timestamps if t >= ts - 60.0]
        call_freq = float(len(recent_ts) + 1)

        projected_tools = list(state.tools) + [tool_name]
        projected_resources = set(state.resources)
        if resource_target:
            projected_resources.add(resource_target)

        is_sensitive = (
            CLASSIFICATION_RANK[classification]
            >= CLASSIFICATION_RANK[DataClassification.CONFIDENTIAL]
        )
        projected_total = state.total_calls + 1
        projected_sensitive = state.sensitive_calls + (1 if is_sensitive else 0)
        sensitive_freq = projected_sensitive / max(1, projected_total)

        avg_duration = (
            float(sum(state.durations_ms) / len(state.durations_ms))
            if state.durations_ms
            else estimated_duration_ms
        )

        return {
            "tool_call_frequency": call_freq,
            "failed_auth_attempts": float(state.failed_attempts),
            "distinct_resources_accessed": float(len(projected_resources)),
            "sensitive_resource_frequency": round(sensitive_freq, 4),
            "request_size_bytes": float(request_size_bytes),
            "execution_duration_ms": round(avg_duration, 4),
            "repeated_tool_requests": float(compute_max_consecutive_repeats(projected_tools)),
            "tool_sequence_entropy": compute_sequence_entropy(projected_tools),
        }

    def record_outcome(
        self,
        *,
        session_id: str,
        tool_name: str,
        resource_target: str,
        classification: DataClassification,
        blocked_or_denied: bool,
        duration_ms: float,
        now: float | None = None,
    ) -> None:
        """Update session behavioral state after gateway evaluation/execution."""
        state = self._sessions[session_id]
        ts = now if now is not None else time.monotonic()
        state.timestamps.append(ts)
        state.tools.append(tool_name)
        if resource_target:
            state.resources.add(resource_target)
        state.total_calls += 1
        if (
            CLASSIFICATION_RANK[classification]
            >= CLASSIFICATION_RANK[DataClassification.CONFIDENTIAL]
        ):
            state.sensitive_calls += 1
        if blocked_or_denied:
            state.failed_attempts += 1
        state.durations_ms.append(duration_ms)

    def reset(self, session_id: str | None = None) -> None:
        """Clear tracked behavioral history."""
        if session_id is None:
            self._sessions.clear()
        else:
            self._sessions.pop(session_id, None)
