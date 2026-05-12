from __future__ import annotations

import os

from dotenv import load_dotenv

load_dotenv()

TELEGRAM_TOKEN: str = os.environ["TELEGRAM_TOKEN"]
DATABASE_URL: str = os.environ["DATABASE_URL"]
CF_API_BASE: str = os.getenv("CF_API_BASE", "https://api.cloudflare.com/client/v4")

# Encryption key for CF API tokens stored in DB.
# Generate with: python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
# Set TOKEN_ENCRYPTION_KEY env var or fall back to a file-based key.
_raw_key = os.getenv("TOKEN_ENCRYPTION_KEY", "")
if not _raw_key:
    _key_file = os.path.join(os.path.dirname(__file__), ".token_key")
    if os.path.exists(_key_file):
        with open(_key_file, "rb") as fh:
            _raw_key = fh.read().decode().strip()
    else:
        # Auto-generate and persist key on first run
        from cryptography.fernet import Fernet

        _raw_key = Fernet.generate_key().decode()
        with open(_key_file, "w") as fh:
            fh.write(_raw_key)

TOKEN_ENCRYPTION_KEY: str = _raw_key

# Telegram chat ID to send alerts to (required for monitoring)
# Can be a user ID or group/channel ID (with - prefix for groups)
ALERT_CHAT_ID: str = os.getenv("ALERT_CHAT_ID", "")

# Optional SOCKS5 proxy for Telegram API requests
# Format: socks5://user:password@host:port  or  socks5://host:port
SOCKS5_PROXY: str = os.getenv("SOCKS5_PROXY", "")

# Monitoring intervals (seconds)
MONITOR_INTERVAL_AUDIT: int = int(os.getenv("MONITOR_INTERVAL_AUDIT", "120"))  # 2 min
MONITOR_INTERVAL_DNS: int = int(os.getenv("MONITOR_INTERVAL_DNS", "300"))  # 5 min
MONITOR_INTERVAL_REDIRECTS: int = int(
    os.getenv("MONITOR_INTERVAL_REDIRECTS", "300")
)  # 5 min
MONITOR_INTERVAL_WORKERS: int = int(
    os.getenv("MONITOR_INTERVAL_WORKERS", "300")
)  # 5 min
MONITOR_INTERVAL_SSL: int = int(os.getenv("MONITOR_INTERVAL_SSL", "300"))  # 5 min
MONITOR_INTERVAL_WAF: int = int(os.getenv("MONITOR_INTERVAL_WAF", "600"))  # 10 min
MONITOR_INTERVAL_LB: int = int(os.getenv("MONITOR_INTERVAL_LB", "600"))  # 10 min
MONITOR_INTERVAL_ZONES: int = int(
    os.getenv("MONITOR_INTERVAL_ZONES", "600")
)  # 10 min (zone cache refresh)
