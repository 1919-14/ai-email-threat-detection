from __future__ import annotations

from app.core.config import DEFAULT_RISK_WEIGHTS, Settings


def test_defaults_match_handoff_pack() -> None:
    settings = Settings(_env_file=None, mysql_password="x", database_url="")

    assert settings.groq_model_explain == "openai/gpt-oss-120b"
    assert settings.groq_model_agent == "openai/gpt-oss-20b"
    assert settings.live_link_rendering is False
    assert settings.max_email_bytes == 25 * 1024 * 1024
    assert settings.geoip_db_path == "/models/GeoLite2-City.mmdb"
    assert settings.virustotal_enabled is True
    assert settings.virustotal_rate_per_minute == 4
    assert settings.virustotal_rate_per_day == 500
    assert settings.sandbox_enabled is False
    assert settings.sandbox_jobs_dir == "/data/jobs"


def test_database_url_is_built_and_quoted_when_missing() -> None:
    settings = Settings(
        _env_file=None,
        database_url="",
        mysql_user="threat",
        mysql_password="p@ss/w:d",
        mysql_database="threatdb",
    )

    assert (
        settings.effective_database_url
        == "mysql+pymysql://threat:p%40ss%2Fw%3Ad@mysql:3306/threatdb"
    )


def test_explicit_database_url_wins() -> None:
    settings = Settings(
        _env_file=None,
        database_url="mysql+pymysql://u:p@db.example:3306/mydb",
        mysql_password="ignored",
    )

    assert settings.effective_database_url == "mysql+pymysql://u:p@db.example:3306/mydb"


def test_risk_weights_from_env_and_defaults() -> None:
    settings = Settings(_env_file=None)
    assert set(settings.risk_weights) == {"text", "link", "image", "document"}
    assert settings.risk_weights == DEFAULT_RISK_WEIGHTS

    custom = Settings(_env_file=None, risk_weight_text=0.7, risk_weight_link=1.0)
    assert custom.risk_weights["text"] == 0.7
    assert custom.risk_weights["link"] == 1.0
    assert custom.risk_weights["image"] == 0.5


def test_configured_secret_names_never_return_values() -> None:
    # Pass every secret explicitly so CI/developer environment variables cannot leak in.
    settings = Settings(
        _env_file=None,
        groq_api_key="gsk_super-secret-value",
        virustotal_api_key="",
        gmail_client_id="",
        gmail_client_secret="",
        imap_password="",
        jwt_secret="jwt-secret-value",
        fernet_key="",
    )

    names = settings.configured_secret_names()

    assert names == ["GROQ_API_KEY", "JWT_SECRET"]
    assert all("secret-value" not in item for item in names)
