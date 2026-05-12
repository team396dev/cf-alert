from __future__ import annotations

import asyncio
import logging

from apscheduler.schedulers.asyncio import AsyncIOScheduler
from telegram.ext import Application

from bot.handlers import register_handlers
from config import ALERT_CHAT_ID, SOCKS5_PROXY, TELEGRAM_TOKEN
from monitor.runner import run_zone_refresh, setup_scheduler

logging.basicConfig(
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    level=logging.INFO,
)
logger = logging.getLogger(__name__)


async def post_init(app: Application) -> None:
    """Called after bot is initialised — start the monitoring scheduler."""
    if not ALERT_CHAT_ID:
        logger.warning(
            "ALERT_CHAT_ID is not set — monitoring alerts will NOT be sent to Telegram. "
            "Set ALERT_CHAT_ID in your .env file."
        )
        return

    chat_id: int | str
    try:
        chat_id = int(ALERT_CHAT_ID)
    except ValueError:
        chat_id = ALERT_CHAT_ID

    scheduler = AsyncIOScheduler(timezone="UTC")
    setup_scheduler(scheduler, app.bot, chat_id)
    scheduler.start()

    # Store scheduler reference so we can shut it down cleanly
    app.bot_data["scheduler"] = scheduler

    # Immediately run zone refresh on startup so cache is populated
    asyncio.create_task(run_zone_refresh(app.bot, chat_id))

    logger.info("Monitoring scheduler started. Alert chat: %s", chat_id)


async def post_shutdown(app: Application) -> None:
    """Shut down the scheduler gracefully."""
    scheduler: AsyncIOScheduler | None = app.bot_data.get("scheduler")
    if scheduler and scheduler.running:
        scheduler.shutdown(wait=False)
        logger.info("Monitoring scheduler stopped.")


def main() -> None:
    logger.info("Starting CF Alert Bot...")
    builder = (
        Application.builder()
        .token(TELEGRAM_TOKEN)
        .connect_timeout(30.0)
        .read_timeout(30.0)
        .write_timeout(30.0)
        .post_init(post_init)
        .post_shutdown(post_shutdown)
    )
    if SOCKS5_PROXY:
        logger.info("Using SOCKS5 proxy: %s", SOCKS5_PROXY)
        builder = builder.proxy(SOCKS5_PROXY)
    app = builder.build()
    register_handlers(app)
    logger.info("Handlers registered. Starting polling...")
    app.run_polling(drop_pending_updates=True, bootstrap_retries=-1)


if __name__ == "__main__":
    main()
