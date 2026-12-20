from pydantic_settings import BaseSettings

DEFAULT_SECRET_KEY_PLACEHOLDER = "change-this-to-a-random-64-char-secret-key"


class Settings(BaseSettings):
    model_config = {"env_file": ".env", "env_file_encoding": "utf-8", "extra": "ignore"}

    # ── Application & Network ──────────────────────────────────────────────
    app_name: str = "Hik Access System"
    app_env: str = "development"
    host: str = "0.0.0.0"
    port: int = 8000

    # ── Database ───────────────────────────────────────────────────────────
    database_url: str = "sqlite+aiosqlite:///./hikaccess.db"

    # ── Security & Auth ────────────────────────────────────────────────────
    secret_key: str = DEFAULT_SECRET_KEY_PLACEHOLDER
    encryption_key: str = ""
    algorithm: str = "HS256"
    access_token_expire_minutes: int = 480
    cookie_secure: bool = False

    # ── Rate Limiting ──────────────────────────────────────────────────────
    login_rate_limit_max_attempts: int = 10
    login_rate_limit_window_seconds: int = 300

    # ── Bootstrap Admin (used only when users table is empty) ──────────────
    default_admin_username: str = "admin"
    default_admin_password: str = ""
    bootstrap_admin_password: str = ""

    # ── Attendance & Timezone ──────────────────────────────────────────────
    late_threshold_hour: int = 9
    late_threshold_minute: int = 0
    timezone: str = "UTC"
    cross_midnight_threshold_hour: int = 6

    # ── Local Site Seed File (gitignored) ──────────────────────────────────
    factory_seed_file: str = "config/factory_seed.local.json"

    # ── Third-Party SQL Server Defaults ────────────────────────────────────
    sql_server_default_host: str = ""
    sql_server_default_port: int = 1433
    sql_server_default_database: str = ""
    sql_server_default_username: str = ""
    sql_server_default_password: str = ""
    sql_server_default_schema: str = "dbo"
    sql_server_default_table: str = "access_events_log"

    # ── Device Webhook Security ────────────────────────────────────────────
    webhook_allowed_device_ips_only: bool = True
    webhook_secret: str = ""

    # ── Backup & Retention ─────────────────────────────────────────────────
    backup_dir: str = "backups"
    backup_retention_count: int = 14

    # ── Optional Single-Device Fallback ────────────────────────────────────
    device_host: str = ""
    device_port: int = 80
    device_username: str = "admin"
    device_password: str = ""
    device_serial: str = ""
    device_secret: str = ""
    device_use_https: bool = False
    device_face_url_host: str = ""

    # ── AI / LLM ───────────────────────────────────────────────────────────
    ai_enabled: bool = False
    ai_provider: str = "openrouter"
    ai_default_model: str = "deepseek/deepseek-v4-flash"
    ai_rate_limit_per_minute: int = 10
    ai_max_tokens_per_conversation: int = 32000
    ai_backup_provider: str = ""
    ai_backup_model: str = ""

    openrouter_api_key: str = ""
    openrouter_model: str = ""
    openai_api_key: str = ""
    anthropic_api_key: str = ""
    gemini_api_key: str = ""
    deepseek_api_key: str = ""
    local_llm_base_url: str = ""
    local_llm_model: str = ""

    # ── Azure OpenAI ───────────────────────────────────────────────────────
    azure_openai_api_key: str = ""
    azure_openai_endpoint: str = ""
    azure_openai_api_version: str = "2024-10-21"
    azure_openai_model: str = "gpt-4.1-mini"
    azure_openai_deployment_name: str = ""

    def effective_bootstrap_admin_password(self) -> str:
        return (self.default_admin_password or self.bootstrap_admin_password or "").strip()


settings = Settings()
