"""ccguard: a PreToolUse hook that enforces rules where the action happens."""
from .guard import decide, main
from .rules import ALLOW, ASK, DENY, Decision

__all__ = ["decide", "main", "Decision", "ALLOW", "ASK", "DENY"]
__version__ = "0.1.0"
