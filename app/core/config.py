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

    # ── Timezone ───────────────────────────────────────────────────────────
    timezone: str = "UTC"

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
    device_secret: str = ""

    # ── Backup & Retention ─────────────────────────────────────────────────
    backup_dir: str = "backups"
    backup_retention_count: int = 14

    # ── Local USB Fingerprint Bridge (DS-K1F820-F) ─────────────────────────
    usb_fp_bridge_auto_start: bool = True
    usb_fp_bridge_port: int = 18820

    def effective_bootstrap_admin_password(self) -> str:
        return (self.default_admin_password or self.bootstrap_admin_password or "").strip()


settings = Settings()
