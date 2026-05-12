FROM python:3.14-slim

WORKDIR /app

# Install uv for dependency management
RUN pip install --no-cache-dir uv

# Copy project metadata first (for layer caching)
COPY pyproject.toml ./

# Install dependencies into the system Python (no venv needed in Docker)
RUN uv pip install --system --no-cache -r pyproject.toml 2>/dev/null || \
    uv pip install --system --no-cache \
    "python-telegram-bot[job-queue]>=21.0" \
    "sqlalchemy>=2.0" \
    "alembic>=1.13" \
    "asyncpg>=0.29" \
    "cloudflare>=3.0" \
    "python-dotenv>=1.0" \
    "cryptography>=42.0" \
    "apscheduler>=3.10" \
    "httpx[socks]>=0.27"

# Copy application code
COPY . .

# Run alembic migrations then start the bot
CMD ["sh", "-c", "alembic upgrade head && python main.py"]
