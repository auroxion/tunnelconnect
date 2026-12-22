"""The profile's own routing rules, translated for sing-box.

Full-device mode used to ignore the profile's routing entirely: it built its own
rules - LAN direct, the tunnel endpoint direct, everything else through the
tunnel - so the same config behaved one way in proxy mode and another way with
the device routed, and nothing said so. This module turns an xray/v2ray routing
rule into the sing-box equivalent, so a config's split tunnel survives whichever
mode is chosen.

Two rules of translation, both deliberate:

* A rule that cannot be translated faithfully is dropped and named, never
  approximated. A matcher we do not understand dropped from a rule would make
  that rule match *more* than its author wrote, which in a routing table means
  traffic going somewhere they did not send it.
* A rule whose outbound is not the tunnel or a blackhole is dropped and named.
  That is the same rule the core config builder applies: a config does not get
  to route around the tunnel while the window says everything goes through it.

Kept separate from ``tun`` so the table can be tested without an interface, a
netlink socket or a core binary.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable, Sequence
from typing import Any

#: Matchers that carry over to sing-box unchanged.
_DIRECT_FIELDS: tuple[tuple[str, str], ...] = (
    ("protocol", "protocol"),
    ("inboundTag", "inbound"),
    ("user", "user"),
)

#: Matchers with no sing-box equivalent in the config we build. A rule carrying
#: one of these is dropped: dropping just the matcher would widen the rule.
_UNSUPPORTED_FIELDS = (
    "attrs",
    "process",
    "localIP",
    "localPort",
)


def _domain_entries(values: Iterable[Any]) -> dict[str, list[str]]:
    """xray's domain matcher forms, split into the sing-box matchers they mean.

    xray writes all of them in one list, with prefixes: a plain name matches the
    name and its subdomains, ``full:`` matches exactly, ``domain:`` matches the
    name and subdomains, ``keyword:`` is a substring, ``regexp:`` is a regular
    expression. sing-box has one matcher per form, so the list is sorted into
    them rather than copied across, where a plain name would have become an
    exact match and silently stopped covering subdomains.
    """
    out: dict[str, list[str]] = {}
    for raw in values:
        entry = str(raw).strip()
        if not entry:
            continue
        lowered = entry.lower()
        if lowered.startswith("full:"):
            out.setdefault("domain", []).append(entry[5:])
        elif lowered.startswith("domain:"):
            out.setdefault("domain_suffix", []).append(entry[7:])
        elif lowered.startswith("keyword:"):
            out.setdefault("domain_keyword", []).append(entry[8:])
        elif lowered.startswith("regexp:"):
            out.setdefault("domain_regex", []).append(entry[7:])
        elif lowered.startswith("geosite:"):
            # A geosite category is a rule list we do not have; guessing at its
            # contents would route traffic the author never named.
            raise ValueError(f"geosite:{entry[8:]} is a rule list, not a domain")
        elif lowered.startswith("ext:"):
            raise ValueError(f"{entry} is an external rule list, not a domain")
        else:
            out.setdefault("domain_suffix", []).append(entry)
    return out


def _ports(value: Any) -> list[int | str]:
    """xray's port field, as sing-box writes it.

    xray takes ``53``, ``53,443``, ``1000-2000`` and any mix; sing-box takes a
    list where a range is written ``1000:2000``. A range that is malformed is a
    refusal, not something to skip.
    """
    if isinstance(value, int):
        return [value]
    if isinstance(value, str):
        items: list[str] = [part.strip() for part in value.split(",") if part.strip()]
    elif isinstance(value, Sequence):
        items = [str(part).strip() for part in value if str(part).strip()]
    else:
        raise ValueError(f"{value!r} is not a port list")
    out: list[int | str] = []
    for item in items:
        if "-" in item:
            low, _, high = item.partition("-")
            if not low.strip().isdigit() or not high.strip().isdigit():
                raise ValueError(f"{item!r} is not a port range")
            out.append(f"{int(low)}:{int(high)}")
        elif item.isdigit():
            out.append(int(item))
        else:
            raise ValueError(f"{item!r} is not a port")
    return out


def _cidrs(values: Any) -> list[str]:
    """xray's ip field, as sing-box writes it: a bare address becomes a /32 or /128."""
    if isinstance(values, str):
        items = [part.strip() for part in values.split(",") if part.strip()]
    elif isinstance(values, Sequence):
        items = [str(part).strip() for part in values if str(part).strip()]
    else:
        raise ValueError(f"{values!r} is not an address list")
    out: list[str] = []
    for item in items:
        if "/" in item:
            network = ipaddress.ip_network(item, strict=False)
        else:
            address = ipaddress.ip_address(item)
            network = ipaddress.ip_network(f"{address}/{address.max_prefixlen}", strict=False)
        out.append(str(network))
    return out


def translate_rule(
    rule: dict[str, Any],
    *,
    tunnel_tag: str,
    blackhole_tags: Iterable[str] = (),
    known_tags: Iterable[str] | None = None,
    modern_actions: bool = True,
    inbound_tag: str = "tun-in",
    block_tag: str = "block-out",
    outbound: str | None = None,
) -> tuple[dict[str, Any] | None, str]:
    """One xray routing rule as a sing-box rule, or ``(None, why)``.

    ``known_tags`` is the set of outbounds the sing-box config will have. A rule
    naming anything else is dropped: an outbound that does not exist in this
    config cannot be honoured, and treating it as "direct" would be a
    route-around-the-tunnel by another name.
    """
    if not isinstance(rule, dict):
        return None, "not an object"

    for field in _UNSUPPORTED_FIELDS:
        if rule.get(field):
            return None, f"the {field} matcher has no sing-box equivalent"

    tag = rule.get("outboundTag")
    if rule.get("balancerTag") and not tag:
        return None, f"a balancer ({rule['balancerTag']}) has no sing-box equivalent"

    blackholes = set(blackhole_tags)
    known = set(known_tags) if known_tags is not None else None
    if isinstance(tag, str) and tag.strip():
        if tag not in blackholes and tag != tunnel_tag:
            if known is not None and tag not in known:
                return None, f"it names the outbound {tag!r}, which this config does not have"
            return None, f"it sends traffic to {tag!r} instead of the tunnel"
    else:
        return None, "it names no outbound"

    translated: dict[str, Any] = {}
    try:
        if rule.get("domain"):
            translated.update(_domain_entries(rule["domain"]))
        if rule.get("ip"):
            translated["ip_cidr"] = _cidrs(rule["ip"])
        if rule.get("source"):
            translated["source_ip_cidr"] = _cidrs(rule["source"])
        if rule.get("port"):
            translated["port"] = _ports(rule["port"])
        if rule.get("sourcePort"):
            translated["source_port"] = _ports(rule["sourcePort"])
        if rule.get("network"):
            networks = [str(part).strip().lower() for part in str(rule["network"]).split(",")]
            translated["network"] = [item for item in networks if item in {"tcp", "udp"}]
            if not translated["network"]:
                raise ValueError(f"{rule['network']!r} names no network")
    except ValueError as exc:
        return None, str(exc)

    for source, target in _DIRECT_FIELDS:
        value = rule.get(source)
        if not value:
            continue
        if source == "inboundTag":
            # The only inbound this config has is ours. A rule naming the
            # profile's own inbound tags would match nothing, and carrying the
            # tag across would make sing-box refuse the whole config.
            return None, f"it matches the inbound {value!r}, which this config does not have"
        if source == "protocol":
            translated["protocol"] = [str(value)]
        else:
            translated["user"] = [str(value)]

    if not translated:
        return None, "no matcher left to translate"

    if tag in blackholes:
        if modern_actions:
            translated["action"] = "reject"
        else:
            translated["outbound"] = block_tag
    else:
        # ``tunnel_tag`` is the name the profile's rules use for the tunnel;
        # ``outbound`` is the name of the outbound in the config being built.
        # They are not the same string: full-device mode's tunnel is its own
        # SOCKS upstream, whatever the profile called its outbound.
        translated["outbound"] = outbound or tunnel_tag
        if not modern_actions:
            translated.pop("action", None)
    return translated, ""


def translate_rules(
    rules: Any,
    *,
    tunnel_tag: str,
    blackhole_tags: Iterable[str] = (),
    known_tags: Iterable[str] | None = None,
    modern_actions: bool = True,
    inbound_tag: str = "tun-in",
    block_tag: str = "block-out",
    outbound: str | None = None,
) -> tuple[list[dict[str, Any]], list[str]]:
    """Translate a profile's routing rules, and say what was dropped and why.

    The notes are written for the log, in the same voice as the core config
    builder's: the index of the rule, and the reason it is not here.
    """
    kept: list[dict[str, Any]] = []
    notes: list[str] = []
    for index, rule in enumerate(rules if isinstance(rules, Sequence) and not isinstance(rules, str) else []):
        translated, why = translate_rule(
            rule,
            tunnel_tag=tunnel_tag,
            blackhole_tags=blackhole_tags,
            known_tags=known_tags,
            modern_actions=modern_actions,
            inbound_tag=inbound_tag,
            block_tag=block_tag,
            outbound=outbound,
        )
        if translated is None:
            notes.append(f"dropped routing rule {index} from the profile: {why}")
            continue
        kept.append(translated)
    return kept, notes


def blackhole_tags(outbounds: Any) -> set[str]:
    """The tags of outbounds that send traffic nowhere.

    A rule that blocks an ad list leaks nothing, so it keeps working. The tag is
    not trusted for that: the outbound it names has to be a blackhole, whatever
    it is called.
    """
    tags: set[str] = set()
    for outbound in outbounds or []:
        if not isinstance(outbound, dict):
            continue
        tag = outbound.get("tag")
        if isinstance(tag, str) and tag and outbound.get("protocol") == "blackhole":
            tags.add(tag)
    return tags


def tunnel_tag(config: dict[str, Any], selected: Any) -> str:
    """The tag of the outbound the profile selected, or the first one.

    The profile's own tag is used where it has one, so a rule that names it keeps
    meaning the tunnel after translation.
    """
    outbounds = config.get("outbounds") if isinstance(config, dict) else None
    if isinstance(outbounds, list):
        for outbound in outbounds:
            if isinstance(outbound, dict) and outbound == selected:
                tag = outbound.get("tag")
                if isinstance(tag, str) and tag:
                    return tag
        for outbound in outbounds:
            if isinstance(outbound, dict):
                tag = outbound.get("tag")
                if isinstance(tag, str) and tag:
                    return tag
    return "proxy-out"
