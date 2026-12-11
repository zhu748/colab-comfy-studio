import os
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore", case_sensitive=False)
    studio_timezone: str = "Asia/Shanghai"

    @field_validator("studio_timezone")
    @classmethod
    def validate_timezone(cls, value: str) -> str:
        try:
            ZoneInfo(value)
        except (ZoneInfoNotFoundError, ValueError) as exc:
            raise ValueError("STUDIO_TIMEZONE must be an IANA timezone") from exc
        return value

    database_url: str = "sqlite:///./data/studio.db"
    data_dir: Path = Path("./data")
    site_url: str = "http://localhost:8788"
    studio_password: str = ""
    studio_session_ttl_seconds: int = Field(default=43200, ge=300, le=2592000)
    oidc_enabled: bool = False
    oidc_provider_name: str = "Authentik"
    oidc_issuer_url: str = ""
    oidc_client_id: str = ""
    oidc_client_secret: str = ""
    oidc_token_endpoint_auth_method: str = ""
    oidc_redirect_uri: str = ""
    oidc_scopes: str = "openid profile email"
    oidc_session_max_age_seconds: int = Field(default=900, ge=300, le=2592000)
    oidc_auto_redirect: bool = True
    oidc_disable_password_login: bool = False
    oidc_allowed_emails: str = ""
    oidc_allowed_groups: str = ""
    oidc_allowed_subs: str = ""
    oidc_allow_any_authenticated: bool = False
    encryption_key: str = ""
    session_secret: str = ""
    environment: str = "development"
    colab_proxy_url: SecretStr = SecretStr("")
    colab_proxy_host: str = "127.0.0.1"
    colab_proxy_port: int = Field(default=18790, ge=1024, le=65535)
    colab_proxy_bridge_bin: str = ""
    max_upload_bytes: int = 100 * 1024 * 1024
    allowed_hosts: list[str] = []
    studio_api_token: str = ""
    creation_comfy_url: str = ""
    native_comfy_connection_mode: str = ""
    studio_internal_relay_port: int = Field(default=18789, ge=0, le=65535)
    studio_internal_relay_url: str = ""

    @field_validator("studio_internal_relay_port")
    @classmethod
    def validate_relay_port(cls, port: int) -> int:
        if 0 < port < 1024:
            raise ValueError("STUDIO_INTERNAL_RELAY_PORT must be zero or at least 1024")
        return port

    native_comfy_url: str = ""
    native_comfy_backend_url: str = ""
    native_comfy_idle_minutes: int = Field(default=120, ge=1)
    native_comfy_max_runtime_minutes: int = Field(default=720, ge=1)
    native_comfy_cache_max_age_minutes: int = Field(default=60, ge=1, le=153722867)
    native_comfy_cache_gb: int = Field(default=20, ge=1, le=2**31 - 1)
    native_comfy_local_auto_cleanup: bool = True
    native_comfy_local_min_free_gb: int = Field(default=20, ge=5, le=500)
    native_comfy_download_mode: str = "range6"
    native_comfy_download_concurrency: int = Field(default=6, ge=1, le=8)
    native_comfy_download_segment_mb: int = Field(default=32, ge=4, le=128)
    native_comfy_download_min_parallel_mb: int = Field(default=32, ge=1, le=1024)
    native_comfy_max_upload_mb: int = Field(default=2048, ge=1)
    gpu_auto_recovery_enabled: bool = False
    gpu_auto_recovery_max_rounds: int = Field(default=3, ge=1, le=10)
    gpu_auto_recovery_min_remaining_minutes: int = Field(default=15, ge=1)
    gpu_auto_recovery_max_job_retries: int = Field(default=1, ge=0, le=3)
    gpu_auto_recovery_backoff_base_seconds: int = Field(default=30, ge=10, le=300)
    gpu_auto_recovery_round_timeout_seconds: int = Field(default=600, ge=60, le=3600)
    gpu_auto_recovery_startup_grace_seconds: int = Field(default=30, ge=0, le=300)
    gpu_auto_recovery_max_vps_outage_minutes: int = Field(default=18, ge=5, le=60)
    gpu_active_keepalive: bool = True
    gpu_in_vm_self_heal: bool = True
    prompt_library_proxy_url: str = ""
    danbooru_proxy_url: str = ""
    posewear_proxy_url: str = ""
    prompt_image_cache_mb: int = Field(default=256, ge=16, le=4096)
    native_preview_cache_mb: int = Field(default=512, ge=32, le=16384)
    llm_allow_private_endpoints: bool = False
    llm_allowed_private_hosts: str = ""
    llm_http_proxy: str = ""
    llm_trust_env_proxy: bool = False
    # LoRA Training Studio (Stage 1+ dataset & Stage 2+ training operational guardrails)
    lora_training_enabled: bool = True
    lora_fizgig_native_enabled: bool = True
    lora_fizgig_commit: str = "f5fec2bbfdb226c921944696fe3f3b6a05468a1c"
    lora_fizgig_public_url: str = ""
    lora_fizgig_listen_port: int = Field(default=0, ge=0, le=65535)
    lora_fizgig_allow_lan: bool = False
    lora_fizgig_idle_retention_minutes: int = Field(default=15, ge=5, le=60)
    lora_train_max_post_idle_minutes: int = Field(default=60, ge=1, le=240)
    lora_train_max_runtime_minutes: int = Field(default=360, ge=30, le=720)
    lora_train_graceful_stop_lead_minutes: int = Field(default=10, ge=1, le=60)
    lora_train_graceful_upload_timeout_seconds: int = Field(default=360, ge=30, le=1800)
    lora_fizgig_max_sync_file_mb: int = Field(default=4096, ge=64, le=32768)
    lora_train_env_cache_enabled: bool = False
    lora_dataset_max_images: int = Field(default=500, ge=1, le=5000)
    lora_dataset_max_zip_mb: int = Field(default=2048, ge=16, le=16384)
    lora_dataset_upload_chunk_mb: int = Field(default=64, ge=1, le=100)
    lora_dataset_max_export_mb: int = Field(default=4096, ge=64, le=16384)
    lora_dataset_export_max_concurrency: int = Field(default=2, ge=1, le=8)
    lora_dataset_allow_cross_account_import: bool = True
    lora_caption_batch_flush_size: int = Field(default=5, ge=1, le=100)
    lora_caption_max_borrow_images: int = Field(default=80, ge=1, le=500)

    @field_validator("lora_fizgig_listen_port")
    @classmethod
    def validate_fizgig_listen_port(cls, port: int) -> int:
        if 0 < port < 1024:
            raise ValueError("LORA_FIZGIG_LISTEN_PORT must be zero or at least 1024")
        return port


if os.getenv("STUDIO_OFFLINE_TEST") == "1":
    from .offline import install
    install()
    settings = Settings(_env_file=None)
else:
    settings = Settings(_env_file=None) if os.getenv("ENVIRONMENT") == "offline-test" else Settings()
