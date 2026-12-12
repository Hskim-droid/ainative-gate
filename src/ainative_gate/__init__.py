"""ainative-gate: Zero-dependency deterministic verification & publication gate for AI agents."""
from __future__ import annotations

from typing import TYPE_CHECKING, Any

from .benchmark import run_benchmark
from .gate import DEFAULT_PATTERN_ID, GateError, evaluate_gate
from .verifier import VerificationError, redact_secret_preview, verify_deliverable, verify_text

if TYPE_CHECKING:
    from .mcp_server import MCPServer

__version__ = "0.1.1"

__all__ = [
    "__version__",
    "DEFAULT_PATTERN_ID",
    "GateError",
    "MCPServer",
    "VerificationError",
    "evaluate_gate",
    "redact_secret_preview",
    "run_benchmark",
    "verify_deliverable",
    "verify_text",
]


def __getattr__(name: str) -> Any:
    if name == "MCPServer":
        from .mcp_server import MCPServer

        return MCPServer
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
