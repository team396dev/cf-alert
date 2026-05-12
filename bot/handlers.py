from __future__ import annotations

import logging
import uuid
from datetime import timezone

from telegram import Update
from telegram.constants import ParseMode
from telegram.error import NetworkError, TimedOut
from telegram.ext import (
    CallbackQueryHandler,
    CommandHandler,
    ContextTypes,
    ConversationHandler,
    MessageHandler,
    filters,
)

from bot.keyboards import accounts_inline, confirm_delete_inline, main_menu_keyboard
from bot.states import ADD_NAME, ADD_TOKEN
from cf.client import CFClient
from store.db import AsyncSessionLocal
from store.repo import AccountRepo, SnapshotRepo, ZoneRepo

logger = logging.getLogger(__name__)


# ── helpers ──────────────────────────────────────────────────────────────────


async def _reply_main(update: Update, text: str, **kwargs) -> None:
    await update.message.reply_text(text, reply_markup=main_menu_keyboard(), **kwargs)


def _fmt_account(acc, idx: int | None = None) -> str:
    status_icon = "✅" if acc.status.value == "active" else "❌"
    created = acc.created_at.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M")
    prefix = f"{idx}. " if idx is not None else ""
    lines = [f"{prefix}{status_icon} <b>{acc.name}</b>"]
    lines.append(f"   Статус: {acc.status.value}")
    lines.append(f"   ID: <code>{acc.id}</code>")
    lines.append(f"   Добавлен: {created} UTC")
    if acc.last_error:
        lines.append(f"   ⚠️ Ошибка: {acc.last_error}")
    return "\n".join(lines)


# ── /status ──────────────────────────────────────────────────────────────────


async def cmd_status(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> None:
    """Show monitoring status: accounts, zones, recent alerts."""
    async with AsyncSessionLocal() as session:
        repo = AccountRepo(session)
        accounts = await repo.get_all()

    if not accounts:
        await _reply_main(
            update,
            "📊 <b>Статус мониторинга</b>\n\nАккаунты не добавлены.",
            parse_mode=ParseMode.HTML,
        )
        return

    lines = ["📊 <b>Статус мониторинга CF Alert</b>\n"]
    for acc in accounts:
        status_icon = "✅" if acc.status.value == "active" else "❌"
        async with AsyncSessionLocal() as session:
            zone_repo = ZoneRepo(session)
            zones = await zone_repo.get_zones_for_account(acc.id)
            snap_repo = SnapshotRepo(session)
            recent = await snap_repo.get_recent_alerts(acc.id, limit=3)

        lines.append(f"{status_icon} <b>{acc.name}</b> — {len(zones)} зон")
        if zones:
            zone_names = ", ".join(z.zone_name for z in zones[:5])
            if len(zones) > 5:
                zone_names += f" (+{len(zones) - 5})"
            lines.append(f"   🌐 {zone_names}")
        if recent:
            lines.append("   📋 Последние алерты:")
            for alert in recent:
                from datetime import timezone as tz_

                ts = alert.sent_at.astimezone(tz_.utc).strftime("%m-%d %H:%M")
                sev_icon = {"critical": "🚨", "warn": "⚠️", "info": "ℹ️"}.get(
                    alert.severity, "📌"
                )
                zone_disp = alert.zone_name or "[account]"
                lines.append(f"   {sev_icon} {ts} [{alert.category}] {zone_disp}")
        lines.append("")

    scheduler = ctx.bot_data.get("scheduler") if ctx.bot_data else None
    if scheduler and scheduler.running:
        jobs = scheduler.get_jobs()
        lines.append(f"⏱ Планировщик: {len(jobs)} задач активно")
        for job in jobs:
            next_run = job.next_run_time
            if next_run:
                next_str = next_run.strftime("%H:%M:%S UTC")
                lines.append(f"   • {job.name}: следующий запуск {next_str}")
    else:
        lines.append("⏱ Планировщик: <b>не запущен</b> (ALERT_CHAT_ID не задан?)")

    await _reply_main(update, "\n".join(lines), parse_mode=ParseMode.HTML)


# ── /start ────────────────────────────────────────────────────────────────────


async def cmd_start(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> None:
    text = (
        "👋 <b>CF Alert Bot</b>\n\n"
        "Мониторинг изменений в Cloudflare аккаунтах.\n\n"
        "Выберите действие:"
    )
    await update.message.reply_text(
        text, reply_markup=main_menu_keyboard(), parse_mode=ParseMode.HTML
    )


# ── ADD ACCOUNT conversation ───────────────────────────────────────────────────


async def add_start(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> int:
    await update.message.reply_text(
        "📝 <b>Добавление аккаунта Cloudflare</b>\n\n"
        "Введите <b>название</b> аккаунта (например: «My Corp CF»):\n\n"
        "/cancel — отмена",
        parse_mode=ParseMode.HTML,
    )
    return ADD_NAME


async def add_got_name(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> int:
    name = update.message.text.strip()
    if not name:
        await update.message.reply_text(
            "❌ Название не может быть пустым. Введите ещё раз:"
        )
        return ADD_NAME
    ctx.user_data["add_name"] = name
    await update.message.reply_text(
        f"✅ Название: <b>{name}</b>\n\n"
        "Теперь введите <b>API Token</b> Cloudflare:\n"
        "<i>(токен будет зашифрован перед сохранением)</i>\n\n"
        "/cancel — отмена",
        parse_mode=ParseMode.HTML,
    )
    return ADD_TOKEN


async def add_got_token(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> int:
    token = update.message.text.strip()
    name = ctx.user_data.get("add_name", "")

    # Delete user message with token for security
    try:
        await update.message.delete()
    except Exception:
        pass

    if not token:
        await update.message.reply_text(
            "❌ Токен не может быть пустым. Введите ещё раз:"
        )
        return ADD_TOKEN

    msg = await ctx.bot.send_message(
        update.effective_chat.id,
        "🔄 Проверяю токен через Cloudflare API...",
    )

    cf = CFClient(token)
    ok, status_or_err = await cf.verify_token()

    if not ok:
        await msg.edit_text(
            f"❌ <b>Токен невалиден</b>\n\nОшибка: {status_or_err}\n\n"
            "Попробуйте снова — введите корректный API Token:",
            parse_mode=ParseMode.HTML,
        )
        return ADD_TOKEN

    # Check zones accessible
    zones_ok, zones, zones_err = await cf.list_zones()
    zones_info = (
        f"Доступно зон: {len(zones)}" if zones_ok else f"(зоны недоступны: {zones_err})"
    )

    async with AsyncSessionLocal() as session:
        repo = AccountRepo(session)
        account = await repo.create(name=name, api_token=token)

    await msg.edit_text(
        f"✅ <b>Аккаунт добавлен!</b>\n\n"
        f"Название: <b>{name}</b>\n"
        f"Статус токена: {status_or_err}\n"
        f"{zones_info}\n"
        f"ID: <code>{account.id}</code>",
        parse_mode=ParseMode.HTML,
    )
    await ctx.bot.send_message(
        update.effective_chat.id,
        "Выберите действие:",
        reply_markup=main_menu_keyboard(),
    )
    ctx.user_data.clear()
    return ConversationHandler.END


async def add_cancel(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> int:
    ctx.user_data.clear()
    await _reply_main(update, "❌ Добавление аккаунта отменено.")
    return ConversationHandler.END


# ── LIST ACCOUNTS ──────────────────────────────────────────────────────────────


async def list_accounts(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> None:
    async with AsyncSessionLocal() as session:
        repo = AccountRepo(session)
        accounts = await repo.get_all()

    if not accounts:
        await _reply_main(
            update,
            "📋 <b>Аккаунты не добавлены.</b>\n\nИспользуйте «➕ Добавить аккаунт».",
            parse_mode=ParseMode.HTML,
        )
        return

    lines = [f"📋 <b>Аккаунты Cloudflare ({len(accounts)}):</b>\n"]
    for i, acc in enumerate(accounts, 1):
        lines.append(_fmt_account(acc, i))
    await _reply_main(update, "\n\n".join(lines), parse_mode=ParseMode.HTML)


# ── DELETE ACCOUNT ─────────────────────────────────────────────────────────────


async def delete_start(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> None:
    async with AsyncSessionLocal() as session:
        repo = AccountRepo(session)
        accounts = await repo.get_all()

    if not accounts:
        await _reply_main(update, "📋 Нет аккаунтов для удаления.")
        return

    await update.message.reply_text(
        "🗑 <b>Выберите аккаунт для удаления:</b>",
        reply_markup=accounts_inline(accounts),
        parse_mode=ParseMode.HTML,
    )


async def delete_confirm_cb(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> None:
    query = update.callback_query
    await query.answer()
    account_id_str = query.data.split(":", 1)[1]

    async with AsyncSessionLocal() as session:
        repo = AccountRepo(session)
        account = await repo.get_by_id(uuid.UUID(account_id_str))

    if not account:
        await query.edit_message_text("❌ Аккаунт не найден.")
        return

    await query.edit_message_text(
        f"⚠️ Удалить аккаунт <b>{account.name}</b>?\n"
        f"ID: <code>{account.id}</code>\n\n"
        "Это действие нельзя отменить.",
        reply_markup=confirm_delete_inline(str(account.id), account.name),
        parse_mode=ParseMode.HTML,
    )


async def delete_yes_cb(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> None:
    query = update.callback_query
    await query.answer()
    account_id_str = query.data.split(":", 1)[1]

    async with AsyncSessionLocal() as session:
        repo = AccountRepo(session)
        account = await repo.get_by_id(uuid.UUID(account_id_str))
        name = account.name if account else "?"
        deleted = await repo.delete(uuid.UUID(account_id_str))

    if deleted:
        await query.edit_message_text(
            f"✅ Аккаунт <b>{name}</b> удалён.",
            parse_mode=ParseMode.HTML,
        )
    else:
        await query.edit_message_text("❌ Аккаунт не найден или уже удалён.")


async def delete_cancel_cb(update: Update, ctx: ContextTypes.DEFAULT_TYPE) -> None:
    query = update.callback_query
    await query.answer()
    await query.edit_message_text("❌ Удаление отменено.")


# ── handler registration ───────────────────────────────────────────────────────


def build_add_conversation() -> ConversationHandler:
    return ConversationHandler(
        entry_points=[
            CommandHandler("add_account", add_start),
            MessageHandler(filters.Regex(r"^➕ Добавить аккаунт$"), add_start),
        ],
        states={
            ADD_NAME: [MessageHandler(filters.TEXT & ~filters.COMMAND, add_got_name)],
            ADD_TOKEN: [MessageHandler(filters.TEXT & ~filters.COMMAND, add_got_token)],
        },
        fallbacks=[CommandHandler("cancel", add_cancel)],
        per_message=False,
    )


async def error_handler(update: object, ctx: ContextTypes.DEFAULT_TYPE) -> None:
    """Log errors; silently ignore transient network issues."""
    err = ctx.error
    if isinstance(err, (TimedOut, NetworkError)):
        logger.warning("Telegram network error (transient): %s", err)
        return
    logger.error("Unhandled exception in update handler", exc_info=err)


def register_handlers(app) -> None:
    from telegram.ext import (
        CallbackQueryHandler,
        CommandHandler,
        MessageHandler,
        filters,
    )

    app.add_error_handler(error_handler)
    app.add_handler(CommandHandler("start", cmd_start))
    app.add_handler(CommandHandler("list_accounts", list_accounts))
    app.add_handler(CommandHandler("delete_account", delete_start))
    app.add_handler(CommandHandler("status", cmd_status))
    app.add_handler(
        MessageHandler(filters.Regex(r"^📋 Список аккаунтов$"), list_accounts)
    )
    app.add_handler(MessageHandler(filters.Regex(r"^🗑 Удалить аккаунт$"), delete_start))
    app.add_handler(
        MessageHandler(filters.Regex(r"^📊 Статус мониторинга$"), cmd_status)
    )
    app.add_handler(build_add_conversation())
    app.add_handler(CallbackQueryHandler(delete_confirm_cb, pattern=r"^del_confirm:"))
    app.add_handler(CallbackQueryHandler(delete_yes_cb, pattern=r"^del_yes:"))
    app.add_handler(CallbackQueryHandler(delete_cancel_cb, pattern=r"^del_cancel$"))
