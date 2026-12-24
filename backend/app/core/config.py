"""Application settings loaded from environment variables.

Never log or print the values of secret settings. `.env.example` lists every
supported variable; extra variables are ignored so the handoff pack's env file
keeps working unchanged.
"""

from __future__ import annotations

from functools import lru_cache
from urllib.parse import quote_plus

from pydantic_settings import BaseSettings, SettingsConfigDict

DEFAULT_RISK_WEIGHTS: dict[str, float] = {
    "text": 0.6,
    "link": 0.9,
    "image": 0.5,
    "document": 0.95,
}


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    app_name: str = "AI Email Threat Platform"
    app_version: str = "0.1.0"
    app_env: str = "development"
    log_level: str = "INFO"

    # Database / queue
    mysql_database: str = "threatdb"
    mysql_user: str = "threat"
    mysql_password: str = ""
    mysql_root_password: str = ""
    database_url: str = ""
    redis_url: str = "redis://redis:6379/0"

    # Auth / crypto
    jwt_secret: str = ""
    jwt_expire_minutes: int = 43200
    fernet_key: str = ""
    admin_email: str = ""
    admin_password: str = ""
    # Offline demo seed credentials (only created when `python -m app.demo` runs).
    demo_analyst_email: str = "analyst@aetd.local"
    demo_analyst_password: str = "analyst-demo-password"
    demo_samples_dir: str = "/samples"

    # External services (names only in logs!)
    # Primary LLM is DeepSeek via TokenRouter; Groq remains the fallback chain.
    llm_provider: str = "deepseek"
    deepseek_api_key: str = ""
    deepseek_api_base_url: str = "https://api.tokenrouter.com/v1"
    deepseek_model_explain: str = "deepseek/deepseek-v4.1-flash-1214-free"
    deepseek_model_agent: str = "deepseek/deepseek-v4.1-flash-1214-free"
    # Reasoning/thinking control ("low", "off"/"none", "medium", "high", or empty).
    deepseek_reasoning_effort: str = "low"
    # Allow slow first token / thinking; fallback Groq uses its own shorter timeout.
    deepseek_explain_timeout_seconds: float = 60.0
    deepseek_explain_max_tokens: int = 2000
    groq_api_key: str = ""
    groq_api_base_url: str = "https://api.groq.com/openai/v1"
    groq_model_explain: str = "openai/gpt-oss-120b"
    groq_model_agent: str = "openai/gpt-oss-20b"
    groq_explain_timeout_seconds: float = 15.0
    groq_explain_max_attempts: int = 2
    groq_explain_backoff_seconds: float = 0.5
    virustotal_api_key: str = ""
    virustotal_enabled: bool = True
    virustotal_rate_per_minute: int = 4
    virustotal_rate_per_day: int = 500
    virustotal_cache_ttl_seconds: int = 6 * 60 * 60
    virustotal_unknown_cache_ttl_seconds: int = 30 * 60
    virustotal_timeout_seconds: float = 10.0
    # No-network sandbox job protocol (shared /data/jobs volume). Disabled by
    # default for local unit runs; docker-compose enables it for api/worker.
    sandbox_enabled: bool = False
    sandbox_jobs_dir: str = "/data/jobs"
    sandbox_timeout_seconds: float = 8.0
    geoip_db_path: str = "/models/GeoLite2-City.mmdb"
    # Text model: bundled TF-IDF baseline by default; "laya" needs the optional
    # requirements-laya.txt runtime and an HF id or local checkpoint in TEXT_MODEL_PATH.
    text_model_backend: str = "baseline"
    text_model_path: str = ""
    text_model_threshold: float = 0.5
    text_model_version: str = ""
    laya_chunk_chars: int = 1000
    gmail_client_id: str = ""
    gmail_client_secret: str = ""
    # Phase 9 Google OAuth / Gmail ecosystem (placeholders; see .env.example).
    google_client_id: str = ""
    google_client_secret: str = ""
    google_redirect_uri: str = "http://127.0.0.1:3000/api/v1/auth/google/callback"
    google_oauth_scopes: str = (
        "openid email profile "
        "https://www.googleapis.com/auth/gmail.modify "
        "https://www.googleapis.com/auth/gmail.labels "
        "https://www.googleapis.com/auth/gmail.send"
    )
    google_auth_uri: str = "https://accounts.google.com/o/oauth2/v2/auth"
    google_token_uri: str = "https://oauth2.googleapis.com/token"
    google_userinfo_uri: str = "https://openidconnect.googleapis.com/v1/userinfo"
    google_revoke_uri: str = "https://oauth2.googleapis.com/revoke"
    google_jwks_uri: str = "https://www.googleapis.com/oauth2/v3/certs"
    google_oauth_timeout_seconds: float = 10.0
    frontend_base_url: str = "http://127.0.0.1:3000"
    oauth_state_ttl_seconds: int = 600
    gmail_api_base_url: str = "https://gmail.googleapis.com/gmail/v1"
    gmail_pubsub_topic: str = ""
    gmail_pubsub_audience: str = ""
    gmail_pubsub_shared_secret: str = ""
    gmail_pubsub_service_account_email: str = ""
    gmail_api_timeout_seconds: float = 15.0
    gmail_api_max_retries: int = 2
    gmail_api_backoff_seconds: float = 0.5
    gmail_sync_max_pages: int = 20
    gmail_sync_max_messages: int = 1000
    gmail_watch_renew_before_hours: int = 24
    imap_host: str = ""
    imap_port: int = 993
    imap_user: str = ""
    imap_password: str = ""
    live_link_rendering: bool = False
    # Offline default: lexical rules only. Enable in .env to run DNS/RDAP/TLS/
    # redirect fast checks in the link analyzer (bounded timeouts, failures
    # recorded as low-risk evidence rather than failing the report).
    link_fast_checks_live: bool = False
    # Isolated Playwright renderer (worker -> browser on the render network).
    browser_service_url: str = "http://browser:8100"
    browser_render_timeout_seconds: float = 10.0
    reference_store_dir: str = "/data/mail/references"
    visual_embeddings_enabled: bool = False
    visual_phash_max_distance: int = 10
    # Bounded link agent (Groq gpt-oss); offline/no-key runs deterministic tools.
    link_agent_enabled: bool = True
    link_agent_max_steps: int = 6
    link_agent_timeout_seconds: float = 60.0
    link_code_classifier_enabled: bool = False

    # Storage
    mail_store_dir: str = "/data/mail"

    # Limits / scoring
    max_email_bytes: int = 25 * 1024 * 1024
    max_links_per_email: int = 50
    max_email_parts: int = 200
    max_email_attachments: int = 50
    max_mime_depth: int = 20
    max_archive_depth: int = 3
    max_archive_ratio: int = 100
    max_archive_entries: int = 1000
    max_archive_uncompressed_bytes: int = 50 * 1024 * 1024
    max_total_uncompressed_bytes: int = 100 * 1024 * 1024
    sync_interval_minutes: int = 15
    risk_weight_text: float = 0.6
    risk_weight_link: float = 0.9
    risk_weight_image: float = 0.5
    risk_weight_document: float = 0.95
    risk_vt_min_engines: int = 3
    risk_vt_floor: float = 90.0
    risk_brand_clone_floor: float = 85.0
    risk_high_confidence_floor: float = 65.0
    analyzer_timeout_seconds: int = 30
    analyzer_max_retries: int = 2

    @property
    def effective_database_url(self) -> str:
        """DATABASE_URL if provided, otherwise build one from MYSQL_* values."""
        if self.database_url:
            return self.database_url
        user = quote_plus(self.mysql_user)
        password = quote_plus(self.mysql_password)
        return f"mysql+pymysql://{user}:{password}@mysql:3306/{self.mysql_database}"

    @property
    def risk_weights(self) -> dict[str, float]:
        return {
            "text": self.risk_weight_text,
            "link": self.risk_weight_link,
            "image": self.risk_weight_image,
            "document": self.risk_weight_document,
        }

    def configured_secret_names(self) -> list[str]:
        """Names (never values) of secrets that are set, for startup diagnostics."""
        mapping = {
            "GROQ_API_KEY": self.groq_api_key,
            "VIRUSTOTAL_API_KEY": self.virustotal_api_key,
            "GMAIL_CLIENT_ID": self.gmail_client_id,
            "GMAIL_CLIENT_SECRET": self.gmail_client_secret,
            "IMAP_PASSWORD": self.imap_password,
            "JWT_SECRET": self.jwt_secret,
            "FERNET_KEY": self.fernet_key,
        }
        return sorted(name for name, value in mapping.items() if value)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
