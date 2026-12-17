"""Typed construction and checking of the xray/v2ray config we generate.

The core rejects the entire config when a single routing rule has no matcher
("this rule has no effective fields", exit 23), so a rule is only ever built
here from a matcher that is known to be non-empty. Rules that arrive from a
profile's own config go through the same check and are dropped with a note
rather than passed on to the core.

Kept separate from the connector so the rules can be tested without spawning
anything.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from typing import Any

#: The fields a "field" routing rule can match on. A rule needs at least one of
#: these with a value; an outboundTag alone is not a rule the core will load.
MATCHER_FIELDS: tuple[str, ...] = (
    "domain",
    "ip",
    "port",
    "sourcePort",
    "localPort",
    "network",
    "source",
    "user",
    "inboundTag",
    "protocol",
    "attrs",
    "process",
    "localIP",
)


class CoreConfigError(ValueError):
    """A config we would have generated is not one the core can load."""


def _carries_value(value: Any) -> bool:
    """Whether a matcher field actually constrains anything."""
    if value is None:
        return False
    if isinstance(value, bool):
        return True
    if isinstance(value, str):
        return bool(value.strip())
    if isinstance(value, (list, tuple, set, dict)):
        return bool(value)
    if isinstance(value, (int, float)):
        return True
    return True


def effective_fields(rule: dict[str, Any]) -> list[str]:
    """The matcher fields in ``rule`` that carry a value."""
    return [field for field in MATCHER_FIELDS if _carries_value(rule.get(field))]


def field_rule(*, outbound_tag: str, matcher: dict[str, Any]) -> dict[str, Any]:
    """Build one routing rule, or refuse to build a rule that matches nothing."""
    if not isinstance(outbound_tag, str) or not outbound_tag.strip():
        raise CoreConfigError("a routing rule needs a non-empty outboundTag")
    unknown = sorted(set(matcher) - set(MATCHER_FIELDS) - {"type", "outboundTag", "ruleTag"})
    if unknown:
        raise CoreConfigError(f"not routing matchers: {', '.join(unknown)}")
    clean = {key: value for key, value in matcher.items() if key in MATCHER_FIELDS and _carries_value(value)}
    if not clean:
        raise CoreConfigError(
            f"routing rule for {outbound_tag!r} would match nothing; it needs at least one of "
            f"{', '.join(MATCHER_FIELDS)}"
        )
    return {"type": "field", **clean, "outboundTag": outbound_tag}


def rule_problem(rule: Any, *, tags: Iterable[str] | None = None) -> str:
    """Why the core would reject this rule, or ``""`` when it is usable."""
    if not isinstance(rule, dict):
        return "not an object"
    tag = rule.get("outboundTag")
    if not isinstance(tag, str) or not tag.strip():
        return "no outboundTag"
    if not effective_fields(rule):
        return f"no effective matcher (only outboundTag {tag!r})"
    known = set(tags) if tags is not None else None
    if known is not None and tag not in known:
        return f"outboundTag {tag!r} is not one of the config's outbounds ({', '.join(sorted(known)) or 'none'})"
    return ""


def sanitize_rules(rules: Any, *, tags: Iterable[str] | None = None) -> tuple[list[dict], list[str]]:
    """Keep the rules the core can load; return the notes for the ones dropped."""
    kept: list[dict] = []
    notes: list[str] = []
    for index, rule in enumerate(rules if isinstance(rules, Sequence) and not isinstance(rules, str) else []):
        problem = rule_problem(rule, tags=tags)
        if problem:
            notes.append(f"dropped routing rule {index} from the profile: {problem}")
            continue
        kept.append(rule)
    return kept, notes


def outbound_tags(config: dict[str, Any]) -> set[str]:
    tags = set()
    for outbound in config.get("outbounds") or []:
        if isinstance(outbound, dict) and isinstance(outbound.get("tag"), str) and outbound["tag"]:
            tags.add(outbound["tag"])
    return tags


def validate_config(config: Any) -> list[str]:
    """Every structural problem that would stop the core loading this config.

    Each entry names where it is, so a failure can be reported as a fact rather
    than as "the config is invalid".
    """
    if not isinstance(config, dict):
        return ["the config is not a JSON object"]
    problems: list[str] = []

    inbounds = config.get("inbounds")
    if not isinstance(inbounds, list) or not inbounds:
        problems.append("inbounds: missing or empty")
    elif not any(isinstance(item, dict) and item.get("port") is not None for item in inbounds):
        problems.append("inbounds: no inbound has a port")

    outbounds = config.get("outbounds")
    tags: set[str] = set()
    if not isinstance(outbounds, list) or not outbounds:
        problems.append("outbounds: missing or empty")
    else:
        for index, outbound in enumerate(outbounds):
            if not isinstance(outbound, dict):
                problems.append(f"outbounds[{index}]: not an object")
                continue
            protocol = outbound.get("protocol")
            if not isinstance(protocol, str) or not protocol.strip():
                problems.append(f"outbounds[{index}]: no protocol")
            tag = outbound.get("tag")
            if isinstance(tag, str) and tag:
                if tag in tags:
                    problems.append(f"outbounds[{index}]: duplicate tag {tag!r}")
                tags.add(tag)

    routing = config.get("routing")
    if routing is not None:
        if not isinstance(routing, dict):
            problems.append("routing: not an object")
        else:
            rules = routing.get("rules", [])
            if not isinstance(rules, list):
                problems.append("routing.rules: not a list")
            else:
                for index, rule in enumerate(rules):
                    problem = rule_problem(rule, tags=tags or None)
                    if problem:
                        problems.append(f"routing.rules[{index}]: {problem}")
    return problems
