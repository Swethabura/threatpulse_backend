from functools import lru_cache

from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = "ThreatPulse"
    app_env: str = "development"
    debug: bool = False
    
    nvd_api_key: SecretStr | None = None
    nvd_api_base_url: str
    cisa_kev_url: str
    
    http_timeout: float = 15.0
    
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore"
    )
    
@lru_cache
def get_settings() -> Settings:
    return Settings()

settings = get_settings()