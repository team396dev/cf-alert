from __future__ import annotations

import json
import logging
from datetime import datetime, timezone

from telegram import Bot
from telegram.constants import ParseMode

from monitor.differs import Change

logger = logging.getLogger(__name__)

CF_DASH_BASE = "https://dash.cloudflare.com"

SEVERITY_EMOJI = {
    "critical": "🚨",
    "warn": "⚠️",
    "info": "ℹ️",
}

CATEGORY_EMOJI = {
    "dns": "🌐",
    "dnssec": "🔐",
    "redirects": "↪️",
    "page_rules": "📄",
    "workers": "⚙️",
    "ssl": "🔒",
    "waf": "🛡️",
    "firewall": "🔥",
    "load_balancers": "⚖️",
    "audit": "📋",
}

_MAX_VALUE_LEN = 80
_MAX_MSG_LEN = 4000


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _truncate(value: object, max_len: int = _MAX_VALUE_LEN) -> str:
    """Render *value* as a compact string and truncate to *max_len* chars."""
    if value is None:
        return "None"
    if isinstance(value, (dict, list)):
        text = json.dumps(value, ensure_ascii=False, separators=(",", ":"), default=str)
    else:
        text = str(value)
    if len(text) > max_len:
        return text[: max_len - 1] + "…"
    return text


def _html_escape(text: str) -> str:
    """Minimal HTML escaping required for Telegram HTML parse mode."""
    return (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def build_alert_title(zone_name: str, category: str, severity: str) -> str:
    """Return a plain-text alert title suitable for logs / notification subjects.

    Example: ``[ALERT][CRITICAL][example.com][DNS]``
    """
    return f"[ALERT][{severity.upper()}][{zone_name}][{category.upper()}]"


def format_change_line(change: Change) -> str:
    """Render a single :class:`~monitor.differs.Change` as a bullet line.

    Format examples::

        • [dns.A.example.com]: <added> → {"name":"example.com",...}
        • [ssl.mode]: full → off
        • [firewall_rule.abc123]: {"action":"block",...} → <removed>
    """
    field_str = _html_escape(change.field)

    if change.old is None:
        old_str = "&lt;added&gt;"
    else:
        old_str = _html_escape(_truncate(change.old))

    if change.new is None:
        new_str = "&lt;removed&gt;"
    else:
        new_str = _html_escape(_truncate(change.new))

    return f"• [{field_str}]: {old_str} → {new_str}"


def format_alert(
    zone_name: str,
    account_name: str,
    category: str,
    severity: str,
    changes: list[Change],
    account_cf_id: str | None = None,
    zone_cf_id: str | None = None,
) -> str:
    """Build a Telegram HTML message for the given set of changes.

    Parameters
    ----------
    zone_name:
        Human-readable zone name (e.g. ``"example.com"``).
    account_name:
        Human-readable account name stored in the database.
    category:
        Category key such as ``"dns"``, ``"ssl"``, ``"audit"``, etc.
    severity:
        One of ``"critical"``, ``"warn"``, ``"info"``.
    changes:
        List of :class:`~monitor.differs.Change` objects to include.
    account_cf_id:
        Cloudflare account ID used to build the dashboard link.
    zone_cf_id:
        Cloudflare zone ID (currently unused in the link, kept for future use).
    """
    sev_emoji = SEVERITY_EMOJI.get(severity, "ℹ️")
    cat_emoji = CATEGORY_EMOJI.get(category, "📌")

    timestamp_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    # --- Header ---
    header = (
        f"{sev_emoji} <b>[{severity.upper()}][{category.upper()}]</b>\n"
        f"🏢 Account: <code>{_html_escape(account_name)}</code>\n"
        f"{cat_emoji} Zone: <code>{_html_escape(zone_name)}</code>"
    )

    # --- Change lines ---
    if changes:
        change_lines = "\n".join(format_change_line(c) for c in changes)
        body = f"<b>Changes detected:</b>\n{change_lines}"
    else:
        body = "<b>Changes detected:</b>\n<i>No details available.</i>"

    # --- Footer ---
    footer_parts: list[str] = [f"🕐 {timestamp_utc}"]
    if account_cf_id and zone_name:
        dash_url = f"{CF_DASH_BASE}/{account_cf_id}/{zone_name}"
        footer_parts.append(f'🔗 <a href="{dash_url}">Open in Cloudflare</a>')
    footer = "\n".join(footer_parts)

    message = f"{header}\n\n{body}\n\n{footer}"

    # Truncate to Telegram's hard limit
    if len(message) > _MAX_MSG_LEN:
        truncation_note = "\n\n<i>[Message truncated]</i>"
        message = message[: _MAX_MSG_LEN - len(truncation_note)] + truncation_note

    return message


async def send_alert(
    bot: Bot,
    chat_id: int | str,
    zone_name: str,
    account_name: str,
    category: str,
    severity: str,
    changes: list[Change],
    account_cf_id: str | None = None,
    zone_cf_id: str | None = None,
) -> bool:
    """Format and send a structured Cloudflare alert via Telegram.

    Returns
    -------
    bool
        ``True`` if the message was delivered successfully, ``False`` on any
        exception (the error is logged at ERROR level).
    """
    text = format_alert(
        zone_name=zone_name,
        account_name=account_name,
        category=category,
        severity=severity,
        changes=changes,
        account_cf_id=account_cf_id,
        zone_cf_id=zone_cf_id,
    )
    try:
        await bot.send_message(
            chat_id=chat_id,
            text=text,
            parse_mode=ParseMode.HTML,
            disable_web_page_preview=True,
        )
        logger.info(
            "Alert sent to %s: %s",
            chat_id,
            build_alert_title(zone_name, category, severity),
        )
        return True
    except Exception:
        logger.exception(
            "Failed to send alert to %s: %s",
            chat_id,
            build_alert_title(zone_name, category, severity),
        )
        return False


async def send_simple_alert(
    bot: Bot,
    chat_id: int | str,
    text: str,
) -> bool:
    """Send a raw text message to *chat_id*.

    Returns
    -------
    bool
        ``True`` on success, ``False`` on any exception.
    """
    try:
        await bot.send_message(chat_id=chat_id, text=text)
        logger.info("Simple alert sent to %s.", chat_id)
        return True
    except Exception:
        logger.exception("Failed to send simple alert to %s.", chat_id)
        return False
