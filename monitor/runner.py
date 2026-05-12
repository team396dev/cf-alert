"""monitor/runner.py — Async monitoring scheduler.

Runs periodic tasks for each Cloudflare account/zone and sends Telegram alerts
when changes are detected.

Scheduling strategy:
  - Zone cache refresh: every MONITOR_INTERVAL_ZONES seconds
  - Audit log poll:     every MONITOR_INTERVAL_AUDIT seconds
  - DNS / Redirects / Workers / SSL / WAF: MONITOR_INTERVAL_DNS etc.
  - Load balancers:     every MONITOR_INTERVAL_LB seconds

All tasks run concurrently per-account using asyncio.gather, with a semaphore
to limit simultaneous Cloudflare API requests.
"""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Any

from telegram import Bot

import config
from alerts.notifier import build_alert_title, send_alert
from cf.client import CFClient
from monitor.differs import (
    Change,
    diff_audit_log,
    diff_dns_records,
    diff_dnssec,
    diff_firewall_rules,
    diff_page_rules,
    diff_rulesets,
    diff_ssl_settings,
    diff_workers_routes,
    stable_hash,
    stable_json,
)
from store.crypto import decrypt_token
from store.db import AsyncSessionLocal
from store.models import Account, AccountStatus
from store.repo import AccountRepo, SnapshotRepo, ZoneRepo

logger = logging.getLogger(__name__)

# Limit concurrent CF API requests across all accounts/zones
_CF_SEMAPHORE = asyncio.Semaphore(10)


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _load_json(text: str | None) -> Any:
    """Safely parse JSON snapshot payload; return None on failure."""
    if not text:
        return None
    try:
        return json.loads(text)
    except Exception:
        return None


async def _notify(
    bot: Bot,
    chat_id: str | int,
    account: Account,
    zone_id: str | None,
    zone_name: str,
    category: str,
    changes: list[Change],
    account_cf_id: str | None = None,
) -> None:
    """Pick highest severity among changes, send alert, log to DB."""
    if not changes:
        return

    severity_order = {"critical": 0, "warn": 1, "info": 2}
    severity = min(
        (c.severity for c in changes),
        key=lambda s: severity_order.get(s, 99),
    )

    title = build_alert_title(zone_name, category, severity)
    payload_str = json.dumps(
        [
            {"field": c.field, "old": c.old, "new": c.new, "severity": c.severity}
            for c in changes
        ],
        ensure_ascii=False,
        default=str,
    )

    # Send Telegram alert
    if chat_id:
        await send_alert(
            bot=bot,
            chat_id=chat_id,
            zone_name=zone_name,
            account_name=account.name,
            category=category,
            severity=severity,
            changes=changes,
            account_cf_id=account_cf_id,
            zone_cf_id=zone_id,
        )

    # Persist to alerts table
    async with AsyncSessionLocal() as session:
        snap_repo = SnapshotRepo(session)
        await snap_repo.create_alert(
            account_id=account.id,
            zone_id=zone_id,
            zone_name=zone_name,
            category=category,
            severity=severity,
            title=title,
            payload=payload_str,
        )

    logger.info("Alert: %s (%d changes)", title, len(changes))


# ---------------------------------------------------------------------------
# Zone-level monitoring tasks
# ---------------------------------------------------------------------------


async def _check_dns(
    bot: Bot,
    chat_id: str | int,
    client: CFClient,
    account: Account,
    zone_id: str,
    zone_name: str,
    account_cf_id: str | None,
) -> None:
    async with _CF_SEMAPHORE:
        ok, records, err = await client.get_dns_records(zone_id)
    if not ok:
        logger.warning("DNS fetch failed for %s: %s", zone_name, err)
        return

    new_hash = stable_hash(records)
    async with AsyncSessionLocal() as session:
        snap_repo = SnapshotRepo(session)
        snap = await snap_repo.get_snapshot(account.id, zone_id, "dns")
        old_data = _load_json(snap.payload) if snap else None

        if snap and snap.payload_hash == new_hash:
            return  # no change

        changes = diff_dns_records(old_data, records)
        await snap_repo.save_snapshot(
            account.id, zone_id, "dns", new_hash, stable_json(records)
        )

    if changes:
        await _notify(
            bot, chat_id, account, zone_id, zone_name, "dns", changes, account_cf_id
        )


async def _check_dnssec(
    bot: Bot,
    chat_id: str | int,
    client: CFClient,
    account: Account,
    zone_id: str,
    zone_name: str,
    account_cf_id: str | None,
) -> None:
    async with _CF_SEMAPHORE:
        ok, data, err = await client.get_dnssec(zone_id)
    if not ok:
        logger.debug("DNSSEC fetch failed for %s: %s", zone_name, err)
        return

    new_hash = stable_hash(data)
    async with AsyncSessionLocal() as session:
        snap_repo = SnapshotRepo(session)
        snap = await snap_repo.get_snapshot(account.id, zone_id, "dnssec")
        old_data = _load_json(snap.payload) if snap else None

        if snap and snap.payload_hash == new_hash:
            return

        changes = diff_dnssec(old_data, data)
        await snap_repo.save_snapshot(
            account.id, zone_id, "dnssec", new_hash, stable_json(data)
        )

    if changes:
        await _notify(
            bot, chat_id, account, zone_id, zone_name, "dnssec", changes, account_cf_id
        )


async def _check_redirects(
    bot: Bot,
    chat_id: str | int,
    client: CFClient,
    account: Account,
    zone_id: str,
    zone_name: str,
    account_cf_id: str | None,
) -> None:
    """Check rulesets (redirect/transform phases) for changes."""
    async with _CF_SEMAPHORE:
        ok, ruleset_list, err = await client.get_rulesets(zone_id)
    if not ok:
        logger.debug("Rulesets fetch failed for %s: %s", zone_name, err)
        return

    # Fetch full details for each ruleset (with rules)
    full_rulesets: list[dict] = []
    for rs in ruleset_list:
        async with _CF_SEMAPHORE:
            rs_ok, rs_data, rs_err = await client.get_ruleset(zone_id, rs["id"])
        if rs_ok:
            full_rulesets.append(rs_data)

    new_hash = stable_hash(full_rulesets)
    async with AsyncSessionLocal() as session:
        snap_repo = SnapshotRepo(session)
        snap = await snap_repo.get_snapshot(account.id, zone_id, "redirects")
        old_data = _load_json(snap.payload) if snap else None

        if snap and snap.payload_hash == new_hash:
            return

        changes = diff_rulesets(old_data, full_rulesets)
        await snap_repo.save_snapshot(
            account.id, zone_id, "redirects", new_hash, stable_json(full_rulesets)
        )

    if changes:
        await _notify(
            bot,
            chat_id,
            account,
            zone_id,
            zone_name,
            "redirects",
            changes,
            account_cf_id,
        )


async def _check_page_rules(
    bot: Bot,
    chat_id: str | int,
    client: CFClient,
    account: Account,
    zone_id: str,
    zone_name: str,
    account_cf_id: str | None,
) -> None:
    async with _CF_SEMAPHORE:
        ok, rules, err = await client.get_page_rules(zone_id)
    if not ok:
        logger.debug("Page rules fetch failed for %s: %s", zone_name, err)
        return

    new_hash = stable_hash(rules)
    async with AsyncSessionLocal() as session:
        snap_repo = SnapshotRepo(session)
        snap = await snap_repo.get_snapshot(account.id, zone_id, "page_rules")
        old_data = _load_json(snap.payload) if snap else None

        if snap and snap.payload_hash == new_hash:
            return

        changes = diff_page_rules(old_data, rules)
        await snap_repo.save_snapshot(
            account.id, zone_id, "page_rules", new_hash, stable_json(rules)
        )

    if changes:
        await _notify(
            bot,
            chat_id,
            account,
            zone_id,
            zone_name,
            "page_rules",
            changes,
            account_cf_id,
        )


async def _check_workers(
    bot: Bot,
    chat_id: str | int,
    client: CFClient,
    account: Account,
    zone_id: str,
    zone_name: str,
    account_cf_id: str | None,
) -> None:
    async with _CF_SEMAPHORE:
        ok, routes, err = await client.get_workers_routes(zone_id)
    if not ok:
        logger.debug("Workers routes fetch failed for %s: %s", zone_name, err)
        return

    new_hash = stable_hash(routes)
    async with AsyncSessionLocal() as session:
        snap_repo = SnapshotRepo(session)
        snap = await snap_repo.get_snapshot(account.id, zone_id, "workers")
        old_data = _load_json(snap.payload) if snap else None

        if snap and snap.payload_hash == new_hash:
            return

        changes = diff_workers_routes(old_data, routes)
        await snap_repo.save_snapshot(
            account.id, zone_id, "workers", new_hash, stable_json(routes)
        )

    if changes:
        await _notify(
            bot, chat_id, account, zone_id, zone_name, "workers", changes, account_cf_id
        )


async def _check_ssl(
    bot: Bot,
    chat_id: str | int,
    client: CFClient,
    account: Account,
    zone_id: str,
    zone_name: str,
    account_cf_id: str | None,
) -> None:
    async with _CF_SEMAPHORE:
        ok, settings, err = await client.get_ssl_settings(zone_id)
    if not ok:
        logger.debug("SSL settings fetch failed for %s: %s", zone_name, err)
        return

    new_hash = stable_hash(settings)
    async with AsyncSessionLocal() as session:
        snap_repo = SnapshotRepo(session)
        snap = await snap_repo.get_snapshot(account.id, zone_id, "ssl")
        old_data = _load_json(snap.payload) if snap else None

        if snap and snap.payload_hash == new_hash:
            return

        changes = diff_ssl_settings(old_data, settings)
        await snap_repo.save_snapshot(
            account.id, zone_id, "ssl", new_hash, stable_json(settings)
        )

    if changes:
        await _notify(
            bot, chat_id, account, zone_id, zone_name, "ssl", changes, account_cf_id
        )


async def _check_waf(
    bot: Bot,
    chat_id: str | int,
    client: CFClient,
    account: Account,
    zone_id: str,
    zone_name: str,
    account_cf_id: str | None,
) -> None:
    async with _CF_SEMAPHORE:
        ok, rules, err = await client.get_firewall_rules(zone_id)
    if not ok:
        logger.debug("Firewall rules fetch failed for %s: %s", zone_name, err)
        return

    new_hash = stable_hash(rules)
    async with AsyncSessionLocal() as session:
        snap_repo = SnapshotRepo(session)
        snap = await snap_repo.get_snapshot(account.id, zone_id, "waf")
        old_data = _load_json(snap.payload) if snap else None

        if snap and snap.payload_hash == new_hash:
            return

        changes = diff_firewall_rules(old_data, rules)
        await snap_repo.save_snapshot(
            account.id, zone_id, "waf", new_hash, stable_json(rules)
        )

    if changes:
        await _notify(
            bot, chat_id, account, zone_id, zone_name, "waf", changes, account_cf_id
        )


async def _check_lb(
    bot: Bot,
    chat_id: str | int,
    client: CFClient,
    account: Account,
    zone_id: str,
    zone_name: str,
    account_cf_id: str | None,
) -> None:
    async with _CF_SEMAPHORE:
        ok, lbs, err = await client.get_load_balancers(zone_id)
    if not ok:
        logger.debug("Load balancers fetch failed for %s: %s", zone_name, err)
        return

    new_hash = stable_hash(lbs)
    async with AsyncSessionLocal() as session:
        snap_repo = SnapshotRepo(session)
        snap = await snap_repo.get_snapshot(account.id, zone_id, "load_balancers")
        old_data = _load_json(snap.payload) if snap else None

        if snap and snap.payload_hash == new_hash:
            return

        # Simple change detection for LBs (no dedicated differ yet)
        if old_data is not None:
            changes = [
                Change(
                    field="load_balancers",
                    old=old_data,
                    new=lbs,
                    severity="warn",
                    description="Load balancer configuration changed",
                )
            ]
        else:
            changes = []

        await snap_repo.save_snapshot(
            account.id, zone_id, "load_balancers", new_hash, stable_json(lbs)
        )

    if changes:
        await _notify(
            bot,
            chat_id,
            account,
            zone_id,
            zone_name,
            "load_balancers",
            changes,
            account_cf_id,
        )


# ---------------------------------------------------------------------------
# Account-level monitoring tasks
# ---------------------------------------------------------------------------


async def _check_audit(
    bot: Bot,
    chat_id: str | int,
    client: CFClient,
    account: Account,
    account_cf_id: str,
) -> None:
    """Poll audit log for new events since last cursor."""
    # Load cursor from snapshot (zone_id=None, category="audit_cursor")
    async with AsyncSessionLocal() as session:
        snap_repo = SnapshotRepo(session)
        cursor_snap = await snap_repo.get_snapshot(account.id, None, "audit_cursor")
        known_ids_snap = await snap_repo.get_snapshot(
            account.id, None, "audit_known_ids"
        )

    cursor: str | None = _load_json(cursor_snap.payload) if cursor_snap else None
    known_ids: set[str] = set(
        _load_json(known_ids_snap.payload) or [] if known_ids_snap else []
    )

    async with _CF_SEMAPHORE:
        ok, events, result_info, err = await client.get_audit_logs(
            account_id=account_cf_id, cursor=cursor
        )
    if not ok:
        logger.debug("Audit log fetch failed for account %s: %s", account.name, err)
        return

    if not events:
        return

    changes = diff_audit_log(None, events, known_ids)

    # Update known IDs (keep last 500 to avoid unbounded growth)
    new_known = known_ids | {e.get("id", "") for e in events}
    if len(new_known) > 500:
        new_known = set(list(new_known)[-500:])

    # Update cursor for next poll
    new_cursor = result_info.get("cursor") if result_info else None

    async with AsyncSessionLocal() as session:
        snap_repo = SnapshotRepo(session)
        ids_hash = stable_hash(sorted(new_known))
        await snap_repo.save_snapshot(
            account.id,
            None,
            "audit_known_ids",
            ids_hash,
            stable_json(sorted(new_known)),
        )
        if new_cursor:
            await snap_repo.save_snapshot(
                account.id,
                None,
                "audit_cursor",
                stable_hash(new_cursor),
                stable_json(new_cursor),
            )

    if changes:
        await _notify(
            bot,
            chat_id,
            account,
            zone_id=None,
            zone_name=f"[account: {account.name}]",
            category="audit",
            changes=changes,
            account_cf_id=account_cf_id,
        )


# ---------------------------------------------------------------------------
# Per-account full check
# ---------------------------------------------------------------------------


async def _refresh_zones(account: Account, client: CFClient) -> list[dict]:
    """Refresh zone cache for account. Returns list of CF zone dicts."""
    async with _CF_SEMAPHORE:
        ok, zones, err = await client.list_zones()
    if not ok:
        logger.warning("Zone list failed for %s: %s", account.name, err)
        return []

    async with AsyncSessionLocal() as session:
        zone_repo = ZoneRepo(session)
        await zone_repo.upsert_zones(account.id, zones)

    return zones


async def _get_account_cf_id(client: CFClient) -> str | None:
    """Try to determine the CF account ID from zones list."""
    async with _CF_SEMAPHORE:
        ok, zones, _ = await client.list_zones()
    if ok and zones:
        # zones[0].account.id is the CF account ID
        return zones[0].get("account", {}).get("id")
    return None


# ---------------------------------------------------------------------------
# Scheduler task functions (called by APScheduler / asyncio loop)
# ---------------------------------------------------------------------------


async def run_zone_checks(
    bot: Bot,
    chat_id: str | int,
    category_tasks: list[str],
) -> None:
    """Run zone-level checks for all active accounts + zones."""
    async with AsyncSessionLocal() as session:
        account_repo = AccountRepo(session)
        accounts = await account_repo.get_all()
        active_accounts = [a for a in accounts if a.status == AccountStatus.active]

    for account in active_accounts:
        token = decrypt_token(account.api_token_enc)
        client = CFClient(token)

        async with AsyncSessionLocal() as session:
            zone_repo = ZoneRepo(session)
            zones = await zone_repo.get_zones_for_account(account.id)

        if not zones:
            # Try refreshing zones first
            cf_zones = await _refresh_zones(account, client)
            # Reload from DB
            async with AsyncSessionLocal() as session:
                zone_repo = ZoneRepo(session)
                zones = await zone_repo.get_zones_for_account(account.id)

        account_cf_id = None
        # Detect CF account ID from zone metadata (cached from list_zones)
        async with AsyncSessionLocal() as session:
            snap_repo = SnapshotRepo(session)
            cf_id_snap = await snap_repo.get_snapshot(account.id, None, "cf_account_id")
            if cf_id_snap:
                account_cf_id = _load_json(cf_id_snap.payload)

        # Build task list per zone
        zone_tasks = []
        for zone in zones:
            for cat in category_tasks:
                checker = _CATEGORY_CHECKERS.get(cat)
                if checker:
                    zone_tasks.append(
                        checker(
                            bot,
                            chat_id,
                            client,
                            account,
                            zone.zone_id,
                            zone.zone_name,
                            account_cf_id,
                        )
                    )

        if zone_tasks:
            results = await asyncio.gather(*zone_tasks, return_exceptions=True)
            for i, r in enumerate(results):
                if isinstance(r, Exception):
                    logger.error("Zone check error: %s", r, exc_info=r)


async def run_audit_checks(bot: Bot, chat_id: str | int) -> None:
    """Run audit log checks for all active accounts."""
    async with AsyncSessionLocal() as session:
        account_repo = AccountRepo(session)
        accounts = await account_repo.get_all()
        active_accounts = [a for a in accounts if a.status == AccountStatus.active]

    tasks = []
    for account in active_accounts:
        token = decrypt_token(account.api_token_enc)
        client = CFClient(token)

        # Get or cache CF account ID
        async with AsyncSessionLocal() as session:
            snap_repo = SnapshotRepo(session)
            cf_id_snap = await snap_repo.get_snapshot(account.id, None, "cf_account_id")

        account_cf_id: str | None = (
            _load_json(cf_id_snap.payload) if cf_id_snap else None
        )

        if not account_cf_id:
            # Discover from zones
            account_cf_id = await _get_account_cf_id(client)
            if account_cf_id:
                async with AsyncSessionLocal() as session:
                    snap_repo = SnapshotRepo(session)
                    await snap_repo.save_snapshot(
                        account.id,
                        None,
                        "cf_account_id",
                        stable_hash(account_cf_id),
                        stable_json(account_cf_id),
                    )

        if account_cf_id:
            tasks.append(_check_audit(bot, chat_id, client, account, account_cf_id))
        else:
            logger.debug("No CF account ID for %s, skipping audit", account.name)

    if tasks:
        results = await asyncio.gather(*tasks, return_exceptions=True)
        for r in results:
            if isinstance(r, Exception):
                logger.error("Audit check error: %s", r, exc_info=r)


async def run_zone_refresh(bot: Bot, chat_id: str | int) -> None:
    """Refresh zone cache for all active accounts."""
    async with AsyncSessionLocal() as session:
        account_repo = AccountRepo(session)
        accounts = await account_repo.get_all()
        active_accounts = [a for a in accounts if a.status == AccountStatus.active]

    for account in active_accounts:
        token = decrypt_token(account.api_token_enc)
        client = CFClient(token)
        cf_zones = await _refresh_zones(account, client)

        # Cache CF account ID
        if cf_zones:
            cf_account_id = cf_zones[0].get("account", {}).get("id")
            if cf_account_id:
                async with AsyncSessionLocal() as session:
                    snap_repo = SnapshotRepo(session)
                    await snap_repo.save_snapshot(
                        account.id,
                        None,
                        "cf_account_id",
                        stable_hash(cf_account_id),
                        stable_json(cf_account_id),
                    )

        logger.info(
            "Zone cache refreshed for %s: %d zones", account.name, len(cf_zones)
        )


# ---------------------------------------------------------------------------
# Category → checker mapping
# ---------------------------------------------------------------------------

_CATEGORY_CHECKERS = {
    "dns": _check_dns,
    "dnssec": _check_dnssec,
    "redirects": _check_redirects,
    "page_rules": _check_page_rules,
    "workers": _check_workers,
    "ssl": _check_ssl,
    "waf": _check_waf,
    "load_balancers": _check_lb,
}


# ---------------------------------------------------------------------------
# APScheduler integration helpers
# ---------------------------------------------------------------------------


def setup_scheduler(scheduler, bot: Bot, chat_id: str | int) -> None:
    """Register all monitoring jobs on the given AsyncIOScheduler."""
    from apscheduler.triggers.interval import IntervalTrigger

    # Zone cache refresh
    scheduler.add_job(
        run_zone_refresh,
        trigger=IntervalTrigger(seconds=config.MONITOR_INTERVAL_ZONES),
        args=[bot, chat_id],
        id="zone_refresh",
        name="Zone cache refresh",
        replace_existing=True,
        misfire_grace_time=60,
    )

    # Audit log (fast, 2 min)
    scheduler.add_job(
        run_audit_checks,
        trigger=IntervalTrigger(seconds=config.MONITOR_INTERVAL_AUDIT),
        args=[bot, chat_id],
        id="audit_check",
        name="Audit log check",
        replace_existing=True,
        misfire_grace_time=30,
    )

    # DNS + DNSSEC + Redirects + Page Rules + Workers + SSL (5 min)
    scheduler.add_job(
        run_zone_checks,
        trigger=IntervalTrigger(seconds=config.MONITOR_INTERVAL_DNS),
        args=[
            bot,
            chat_id,
            ["dns", "dnssec", "redirects", "page_rules", "workers", "ssl"],
        ],
        id="dns_ssl_check",
        name="DNS/SSL/Workers/Redirects check",
        replace_existing=True,
        misfire_grace_time=60,
    )

    # WAF / Firewall (10 min)
    scheduler.add_job(
        run_zone_checks,
        trigger=IntervalTrigger(seconds=config.MONITOR_INTERVAL_WAF),
        args=[bot, chat_id, ["waf"]],
        id="waf_check",
        name="WAF/Firewall check",
        replace_existing=True,
        misfire_grace_time=120,
    )

    # Load balancers (10 min)
    scheduler.add_job(
        run_zone_checks,
        trigger=IntervalTrigger(seconds=config.MONITOR_INTERVAL_LB),
        args=[bot, chat_id, ["load_balancers"]],
        id="lb_check",
        name="Load balancer check",
        replace_existing=True,
        misfire_grace_time=120,
    )

    logger.info(
        "Monitoring scheduler configured with %d jobs", len(scheduler.get_jobs())
    )
