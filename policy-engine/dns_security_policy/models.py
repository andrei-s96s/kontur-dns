from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from uuid import UUID, uuid4


class Action(str, Enum):
    ALLOW = "allow"
    BLOCK = "block"
    MONITOR = "monitor"
    LOG_CONTINUE = "log_continue"


TERMINAL_ACTIONS = frozenset({Action.ALLOW, Action.BLOCK, Action.MONITOR})


@dataclass(frozen=True)
class Rule:
    name: str
    action: Action
    position: int
    domains: tuple[str, ...] = ()
    source_networks: tuple[str, ...] = ()
    qtypes: tuple[str, ...] = ()
    enabled: bool = True
    rule_id: UUID = field(default_factory=uuid4)


@dataclass(frozen=True)
class Match:
    rule_id: UUID
    rule_name: str
    action: Action


@dataclass(frozen=True)
class Decision:
    action: Action
    final_rule_id: UUID | None
    final_rule_name: str
    matched_rules: tuple[Match, ...]
    normalized_domain: str
