from __future__ import annotations

from telegram import InlineKeyboardButton, InlineKeyboardMarkup, ReplyKeyboardMarkup


def main_menu_keyboard() -> ReplyKeyboardMarkup:
    keyboard = [
        ["➕ Добавить аккаунт"],
        ["📋 Список аккаунтов", "📊 Статус мониторинга"],
        ["🗑 Удалить аккаунт"],
    ]
    return ReplyKeyboardMarkup(keyboard, resize_keyboard=True, one_time_keyboard=False)


def accounts_inline(accounts: list) -> InlineKeyboardMarkup:
    """Build an inline keyboard listing accounts for deletion."""
    buttons = [
        [
            InlineKeyboardButton(
                text=f"{'✅' if a.status.value == 'active' else '❌'} {a.name}",
                callback_data=f"del_confirm:{a.id}",
            )
        ]
        for a in accounts
    ]
    buttons.append([InlineKeyboardButton("« Отмена", callback_data="del_cancel")])
    return InlineKeyboardMarkup(buttons)


def confirm_delete_inline(account_id: str, name: str) -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        [
            [
                InlineKeyboardButton(
                    f"✅ Да, удалить «{name}»", callback_data=f"del_yes:{account_id}"
                ),
                InlineKeyboardButton("❌ Отмена", callback_data="del_cancel"),
            ]
        ]
    )
