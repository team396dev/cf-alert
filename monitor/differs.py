from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any

# ---------------------------------------------------------------------------
# Utilities
# ---------------------------------------------------------------------------


def stable_hash(obj: Any) -> str:
    """Stable sha256 of JSON-serialized object (sorted keys)."""
    serialized = json.dumps(obj, sort_keys=True, ensure_ascii=False, default=str)
    return hashlib.sha256(serialized.encode()).hexdigest()


def stable_json(obj: Any) -> str:
    """Stable JSON string."""
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, default=str)


# ---------------------------------------------------------------------------
# Change dataclass
# ---------------------------------------------------------------------------


@dataclass
class Change:
    field: str
    old: Any
    new: Any
    severity: str = "info"  # critical / warn / info
    description: str = ""


# ---------------------------------------------------------------------------
# DNS records
# ---------------------------------------------------------------------------


def diff_dns_records(
    old: list[dict] | None,
    new: list[dict],
) -> list[Change]:
    """Diff two lists of Cloudflare DNS record objects.

    Records are keyed by (type, name, content[:32]) so that multiple records
    with the same type+name (e.g. MX, TXT) are treated as distinct entries.
    """
    # Record types whose content / existence change is considered critical
    _CRITICAL_TYPES = {"A", "AAAA", "CNAME", "NS"}
    _WARN_ADD_REMOVE = {"CAA", "TXT"}

    def _key(r: dict) -> tuple[str, str, str]:
        rtype = str(r.get("type", "")).upper()
        name = str(r.get("name", ""))
        content = str(r.get("content", ""))[:32]
        return (rtype, name, content)

    old_map: dict[tuple, dict] = {_key(r): r for r in (old or [])}
    new_map: dict[tuple, dict] = {_key(r): r for r in new}

    changes: list[Change] = []

    # --- Added records ---
    for k, rec in new_map.items():
        if k not in old_map:
            rtype = k[0]
            if rtype in _CRITICAL_TYPES:
                sev = "critical"
            elif rtype in _WARN_ADD_REMOVE:
                sev = "warn"
            else:
                sev = "warn"
            changes.append(
                Change(
                    field=f"dns.{rtype}.{rec.get('name', '')}",
                    old=None,
                    new=rec,
                    severity=sev,
                    description=f"DNS record added: {rtype} {rec.get('name', '')} → {rec.get('content', '')}",
                )
            )

    # --- Removed records ---
    for k, rec in old_map.items():
        if k not in new_map:
            rtype = k[0]
            if rtype in _CRITICAL_TYPES:
                sev = "critical"
            elif rtype in _WARN_ADD_REMOVE:
                sev = "warn"
            else:
                sev = "warn"
            changes.append(
                Change(
                    field=f"dns.{rtype}.{rec.get('name', '')}",
                    old=rec,
                    new=None,
                    severity=sev,
                    description=f"DNS record removed: {rtype} {rec.get('name', '')} → {rec.get('content', '')}",
                )
            )

    # --- Changed records: compare by (type, name) only, ignoring content slice ---
    # Build a secondary index by (type, name) to detect in-place changes such as
    # content/proxied/ttl modifications (where the content prefix may differ).
    def _base_key(r: dict) -> tuple[str, str]:
        return (str(r.get("type", "")).upper(), str(r.get("name", "")))

    old_by_base: dict[tuple, list[dict]] = {}
    for r in old or []:
        old_by_base.setdefault(_base_key(r), []).append(r)

    new_by_base: dict[tuple, list[dict]] = {}
    for r in new:
        new_by_base.setdefault(_base_key(r), []).append(r)

    # For each (type, name) group, pair records positionally and compare fields.
    for bk in set(old_by_base) & set(new_by_base):
        rtype = bk[0]
        old_recs = old_by_base[bk]
        new_recs = new_by_base[bk]

        for old_r, new_r in zip(old_recs, new_recs):
            # Skip pairs where content prefix already captured as add/remove above
            if _key(old_r) not in new_map and _key(new_r) not in old_map:
                # Both sides are genuinely "changed" records (same position)
                pass
            elif _key(old_r) == _key(new_r):
                # Identical key — no content change; check ttl/proxied
                pass
            else:
                # Content changed; already surfaced as add+remove, skip
                continue

            field_prefix = f"dns.{rtype}.{old_r.get('name', '')}"

            # content change
            if old_r.get("content") != new_r.get("content"):
                sev = "critical" if rtype in _CRITICAL_TYPES else "warn"
                changes.append(
                    Change(
                        field=f"{field_prefix}.content",
                        old=old_r.get("content"),
                        new=new_r.get("content"),
                        severity=sev,
                        description=f"DNS {rtype} {old_r.get('name', '')} content changed",
                    )
                )

            # proxied change
            if old_r.get("proxied") != new_r.get("proxied"):
                changes.append(
                    Change(
                        field=f"{field_prefix}.proxied",
                        old=old_r.get("proxied"),
                        new=new_r.get("proxied"),
                        severity="critical",
                        description=(
                            f"DNS {rtype} {old_r.get('name', '')} proxied changed: "
                            f"{old_r.get('proxied')} → {new_r.get('proxied')}"
                        ),
                    )
                )

            # ttl change (only, i.e. content/proxied already equal)
            if (
                old_r.get("ttl") != new_r.get("ttl")
                and old_r.get("content") == new_r.get("content")
                and old_r.get("proxied") == new_r.get("proxied")
            ):
                changes.append(
                    Change(
                        field=f"{field_prefix}.ttl",
                        old=old_r.get("ttl"),
                        new=new_r.get("ttl"),
                        severity="info",
                        description=f"DNS {rtype} {old_r.get('name', '')} TTL changed",
                    )
                )

    return changes


# ---------------------------------------------------------------------------
# DNSSEC
# ---------------------------------------------------------------------------


def diff_dnssec(old: dict | None, new: dict) -> list[Change]:
    """Diff DNSSEC status objects."""
    old_status = (old or {}).get("status", "unknown")
    new_status = new.get("status", "unknown")

    if old_status == new_status:
        return []

    # Determine severity
    if new_status in ("disabled", "pending") and old_status == "active":
        sev = "critical"
    elif new_status == "active" and old_status in ("disabled", "pending"):
        sev = "warn"
    else:
        sev = "info"

    return [
        Change(
            field="dnssec.status",
            old=old_status,
            new=new_status,
            severity=sev,
            description=f"DNSSEC status changed: {old_status} → {new_status}",
        )
    ]


# ---------------------------------------------------------------------------
# Rulesets
# ---------------------------------------------------------------------------


def diff_rulesets(
    old: list[dict] | None,
    new: list[dict],
) -> list[Change]:
    """Diff Cloudflare Rulesets (WAF / transform / redirect phases)."""

    def _ruleset_severity(phase: str, name: str) -> str:
        ph = phase.lower()
        nm = name.lower()
        if (
            "redirect" in nm
            or ph in ("http_request_dynamic_redirect", "http_request_redirect")
            or "redirect" in ph
        ):
            return "critical"
        if "transform" in ph:
            return "critical"
        return "warn"

    old_map: dict[str, dict] = {r["id"]: r for r in (old or [])}
    new_map: dict[str, dict] = {r["id"]: r for r in new}

    changes: list[Change] = []

    # Added rulesets
    for rid, rs in new_map.items():
        if rid not in old_map:
            sev = _ruleset_severity(rs.get("phase", ""), rs.get("name", ""))
            changes.append(
                Change(
                    field=f"ruleset.{rid}",
                    old=None,
                    new=rs,
                    severity=sev,
                    description=(
                        f"Ruleset added: '{rs.get('name', rid)}' "
                        f"(phase={rs.get('phase', '')})"
                    ),
                )
            )

    # Removed rulesets
    for rid, rs in old_map.items():
        if rid not in new_map:
            sev = _ruleset_severity(rs.get("phase", ""), rs.get("name", ""))
            changes.append(
                Change(
                    field=f"ruleset.{rid}",
                    old=rs,
                    new=None,
                    severity=sev,
                    description=(
                        f"Ruleset removed: '{rs.get('name', rid)}' "
                        f"(phase={rs.get('phase', '')})"
                    ),
                )
            )

    # Changed rules within existing rulesets
    for rid in set(old_map) & set(new_map):
        old_rs = old_map[rid]
        new_rs = new_map[rid]

        old_rules_hash = stable_hash(old_rs.get("rules", []))
        new_rules_hash = stable_hash(new_rs.get("rules", []))

        if old_rules_hash != new_rules_hash:
            sev = _ruleset_severity(new_rs.get("phase", ""), new_rs.get("name", ""))
            changes.append(
                Change(
                    field=f"ruleset.{rid}.rules",
                    old=old_rs.get("rules"),
                    new=new_rs.get("rules"),
                    severity=sev,
                    description=(
                        f"Rules changed in ruleset '{new_rs.get('name', rid)}' "
                        f"(phase={new_rs.get('phase', '')})"
                    ),
                )
            )

    return changes


# ---------------------------------------------------------------------------
# Page Rules
# ---------------------------------------------------------------------------


def diff_page_rules(
    old: list[dict] | None,
    new: list[dict],
) -> list[Change]:
    """Diff Cloudflare Page Rules."""

    def _has_redirect(rule: dict) -> bool:
        for action in rule.get("actions", []):
            if "forwarding_url" in str(action.get("id", "")).lower():
                return True
            if "redirect" in str(action.get("id", "")).lower():
                return True
        return False

    def _actions_summary(rule: dict) -> str:
        return (
            ", ".join(str(a.get("id", "")) for a in rule.get("actions", [])) or "none"
        )

    def _url_pattern(rule: dict) -> str:
        targets = rule.get("targets", [])
        if targets:
            return targets[0].get("constraint", {}).get("value", "?")
        return rule.get("url", "?")

    old_map: dict[str, dict] = {r["id"]: r for r in (old or [])}
    new_map: dict[str, dict] = {r["id"]: r for r in new}

    changes: list[Change] = []

    # Added
    for rid, rule in new_map.items():
        if rid not in old_map:
            sev = "critical" if _has_redirect(rule) else "warn"
            changes.append(
                Change(
                    field=f"page_rule.{rid}",
                    old=None,
                    new=rule,
                    severity=sev,
                    description=(
                        f"Page rule added: '{_url_pattern(rule)}' "
                        f"[{_actions_summary(rule)}]"
                    ),
                )
            )

    # Removed
    for rid, rule in old_map.items():
        if rid not in new_map:
            sev = "critical" if _has_redirect(rule) else "warn"
            changes.append(
                Change(
                    field=f"page_rule.{rid}",
                    old=rule,
                    new=None,
                    severity=sev,
                    description=(
                        f"Page rule removed: '{_url_pattern(rule)}' "
                        f"[{_actions_summary(rule)}]"
                    ),
                )
            )

    # Changed
    for rid in set(old_map) & set(new_map):
        old_r = old_map[rid]
        new_r = new_map[rid]
        if stable_hash(old_r) != stable_hash(new_r):
            sev = (
                "critical" if (_has_redirect(old_r) or _has_redirect(new_r)) else "warn"
            )
            changes.append(
                Change(
                    field=f"page_rule.{rid}",
                    old=old_r,
                    new=new_r,
                    severity=sev,
                    description=(
                        f"Page rule changed: '{_url_pattern(new_r)}' "
                        f"[{_actions_summary(new_r)}]"
                    ),
                )
            )

    return changes


# ---------------------------------------------------------------------------
# Workers Routes
# ---------------------------------------------------------------------------


def diff_workers_routes(
    old: list[dict] | None,
    new: list[dict],
) -> list[Change]:
    """Diff Cloudflare Workers route bindings."""

    old_map: dict[str, dict] = {r["id"]: r for r in (old or [])}
    new_map: dict[str, dict] = {r["id"]: r for r in new}

    changes: list[Change] = []

    # Added
    for rid, route in new_map.items():
        if rid not in old_map:
            changes.append(
                Change(
                    field=f"workers_route.{rid}",
                    old=None,
                    new=route,
                    severity="critical",
                    description=(
                        f"Workers route added: '{route.get('pattern', rid)}' "
                        f"→ script '{route.get('script', '?')}'"
                    ),
                )
            )

    # Removed
    for rid, route in old_map.items():
        if rid not in new_map:
            changes.append(
                Change(
                    field=f"workers_route.{rid}",
                    old=route,
                    new=None,
                    severity="critical",
                    description=(
                        f"Workers route removed: '{route.get('pattern', rid)}' "
                        f"→ script '{route.get('script', '?')}'"
                    ),
                )
            )

    # Changed
    for rid in set(old_map) & set(new_map):
        old_r = old_map[rid]
        new_r = new_map[rid]
        if stable_hash(old_r) != stable_hash(new_r):
            # Determine whether the script binding changed
            script_changed = old_r.get("script") != new_r.get("script")
            sev = (
                "critical" if script_changed else "critical"
            )  # always critical per spec
            changes.append(
                Change(
                    field=f"workers_route.{rid}",
                    old=old_r,
                    new=new_r,
                    severity=sev,
                    description=(
                        f"Workers route changed: '{new_r.get('pattern', rid)}' "
                        f"script '{old_r.get('script', '?')}' → '{new_r.get('script', '?')}'"
                    ),
                )
            )

    return changes


# ---------------------------------------------------------------------------
# SSL Settings
# ---------------------------------------------------------------------------

# Lower index = weaker.  A move toward a lower index is a weakening.
_SSL_STRENGTH: list[str] = ["off", "flexible", "full", "strict"]


def _ssl_index(value: str) -> int:
    """Return strength index of an SSL mode string, -1 if unknown."""
    v = value.lower().replace("_", "").replace(" ", "")
    # Normalise "full_strict" → "strict"
    if "strict" in v:
        return _SSL_STRENGTH.index("strict")
    for i, lvl in enumerate(_SSL_STRENGTH):
        if lvl in v:
            return i
    return -1


def diff_ssl_settings(old: dict | None, new: dict) -> list[Change]:
    """Diff SSL/TLS setting objects."""

    old_s = old or {}
    changes: list[Change] = []

    for key, new_val in new.items():
        old_val = old_s.get(key)
        if old_val == new_val:
            continue

        if key == "ssl":
            old_idx = _ssl_index(str(old_val)) if old_val is not None else -1
            new_idx = _ssl_index(str(new_val))
            sev = "critical" if (new_idx < old_idx or new_idx == 0) else "warn"
            changes.append(
                Change(
                    field="ssl.mode",
                    old=old_val,
                    new=new_val,
                    severity=sev,
                    description=f"SSL mode changed: {old_val} → {new_val}",
                )
            )

        elif key == "always_use_https":
            # Disabling HTTPS enforcement is critical
            disabled = str(new_val).lower() in ("off", "false", "0", "disabled")
            changes.append(
                Change(
                    field="ssl.always_use_https",
                    old=old_val,
                    new=new_val,
                    severity="critical" if disabled else "info",
                    description=f"Always Use HTTPS changed: {old_val} → {new_val}",
                )
            )

        elif key == "min_tls_version":
            # Lower TLS floor is a weakening
            _TLS_ORDER = ["1.0", "1.1", "1.2", "1.3"]

            def _tls_idx(v: Any) -> int:
                try:
                    return _TLS_ORDER.index(str(v))
                except ValueError:
                    return -1

            old_ti = _tls_idx(old_val)
            new_ti = _tls_idx(new_val)
            sev = "warn" if new_ti < old_ti else "info"
            changes.append(
                Change(
                    field="ssl.min_tls_version",
                    old=old_val,
                    new=new_val,
                    severity=sev,
                    description=f"Minimum TLS version changed: {old_val} → {new_val}",
                )
            )

        elif key == "tls_1_3":
            disabled = str(new_val).lower() in ("off", "false", "0", "disabled")
            changes.append(
                Change(
                    field="ssl.tls_1_3",
                    old=old_val,
                    new=new_val,
                    severity="warn" if disabled else "info",
                    description=f"TLS 1.3 changed: {old_val} → {new_val}",
                )
            )

        else:
            changes.append(
                Change(
                    field=f"ssl.{key}",
                    old=old_val,
                    new=new_val,
                    severity="info",
                    description=f"SSL setting '{key}' changed: {old_val} → {new_val}",
                )
            )

    return changes


# ---------------------------------------------------------------------------
# Firewall Rules
# ---------------------------------------------------------------------------


def diff_firewall_rules(
    old: list[dict] | None,
    new: list[dict],
) -> list[Change]:
    """Diff Cloudflare Firewall Rules (legacy)."""

    def _action(rule: dict) -> str:
        return str(rule.get("action", "")).lower()

    old_map: dict[str, dict] = {r["id"]: r for r in (old or [])}
    new_map: dict[str, dict] = {r["id"]: r for r in new}

    changes: list[Change] = []

    # Added
    for rid, rule in new_map.items():
        if rid not in old_map:
            act = _action(rule)
            sev = "critical" if act in ("allow", "bypass") else "warn"
            changes.append(
                Change(
                    field=f"firewall_rule.{rid}",
                    old=None,
                    new=rule,
                    severity=sev,
                    description=(
                        f"Firewall rule added: action='{act}' "
                        f"description='{rule.get('description', rid)}'"
                    ),
                )
            )

    # Removed
    for rid, rule in old_map.items():
        if rid not in new_map:
            act = _action(rule)
            # Removing a block rule is noteworthy
            sev = "warn" if act == "block" else "info"
            changes.append(
                Change(
                    field=f"firewall_rule.{rid}",
                    old=rule,
                    new=None,
                    severity=sev,
                    description=(
                        f"Firewall rule removed: action='{act}' "
                        f"description='{rule.get('description', rid)}'"
                    ),
                )
            )

    # Changed
    for rid in set(old_map) & set(new_map):
        old_r = old_map[rid]
        new_r = new_map[rid]
        if stable_hash(old_r) != stable_hash(new_r):
            act = _action(new_r)
            old_act = _action(old_r)
            if act in ("allow", "bypass"):
                sev = "critical"
            elif old_act == "block" and act != "block":
                sev = "warn"
            else:
                sev = "info"
            changes.append(
                Change(
                    field=f"firewall_rule.{rid}",
                    old=old_r,
                    new=new_r,
                    severity=sev,
                    description=(
                        f"Firewall rule changed: action '{old_act}' → '{act}' "
                        f"description='{new_r.get('description', rid)}'"
                    ),
                )
            )

    return changes


# ---------------------------------------------------------------------------
# Audit Log
# ---------------------------------------------------------------------------


def diff_audit_log(
    old_events: list[dict] | None,
    new_events: list[dict],
    known_ids: set[str],
) -> list[Change]:
    """Surface new audit-log events that have not been seen before.

    Parameters
    ----------
    old_events:
        Previous batch of audit events (currently unused — novelty is
        determined entirely by *known_ids*).
    new_events:
        Latest batch of audit events from the Cloudflare API.
    known_ids:
        Set of event IDs that have already been reported.  Events whose
        ``id`` is present in this set are silently skipped.
    """

    def _event_severity(action: str) -> str:
        a = action.lower()
        if any(kw in a for kw in ("delete", "revoke", "disable")):
            return "critical"
        if any(kw in a for kw in ("create", "add", "update")):
            return "warn"
        return "info"

    changes: list[Change] = []

    for event in new_events:
        event_id = str(event.get("id", ""))
        if event_id in known_ids:
            continue

        # Resolve the action string from various possible field shapes
        action_type: str = (
            event.get("action", {}).get("type", "")
            if isinstance(event.get("action"), dict)
            else str(event.get("action", ""))
        )

        sev = _event_severity(action_type)
        changes.append(
            Change(
                field=action_type or "audit_event",
                old=None,
                new=event,
                severity=sev,
                description=(
                    f"Audit event: {action_type} "
                    f"(actor={event.get('actor', {}).get('email', '?') if isinstance(event.get('actor'), dict) else event.get('actor', '?')})"
                ),
            )
        )
    return changes
