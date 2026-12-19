import os
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

@dataclass
class Settings:
    mode: str = field(default_factory=lambda: os.getenv("APP_MODE", "service"))
    jwt_secret: str = field(default_factory=lambda: os.getenv("JWT_SECRET", ""))
    user_password: str = field(default_factory=lambda: os.getenv("USER_PASSWORD", ""))
    auditor_password: str = field(default_factory=lambda: os.getenv("AUDITOR_PASSWORD", ""))
    admin_password: str = field(default_factory=lambda: os.getenv("ADMIN_PASSWORD", ""))
    database_url: str = field(default_factory=lambda: os.getenv("DATABASE_URL", str(ROOT/"audit.sqlite3")))
    redis_url: str = field(default_factory=lambda: os.getenv("REDIS_URL", "redis://redis:6379/0"))
    pii_backend: str = field(default_factory=lambda: os.getenv("PII_BACKEND", "presidio"))
    llm_backend: str = field(default_factory=lambda: os.getenv("LLM_BACKEND", "mock"))
    llm_url: str = field(default_factory=lambda: os.getenv("LLM_URL", ""))
    llm_model: str = field(default_factory=lambda: os.getenv("LLM_MODEL", ""))
    llm_api_key: str = field(default_factory=lambda: os.getenv("LLM_API_KEY", ""))
    capacity: int = field(default_factory=lambda: int(os.getenv("RATE_CAPACITY", "20")))
    refill: float = field(default_factory=lambda: float(os.getenv("RATE_REFILL", "0.5")))
    ttl: int = field(default_factory=lambda: int(os.getenv("JWT_TTL_SECONDS", "3600")))
    max_input: int = 4000
    max_body: int = 24000
    issuer: str = "llm-security-gateway"
    audience: str = "gateway-api"

    def validate(self):
        if self.mode not in ("service", "demo"):
            raise ValueError("APP_MODE must be service or demo")
        if len(self.jwt_secret) < 32 or self.jwt_secret.startswith("REPLACE_"):
            raise ValueError("Generate a JWT secret using tools/setup_env.py")
        passwords = (self.user_password, self.auditor_password, self.admin_password)
        if any(len(p) < 16 or p.startswith("REPLACE_") for p in passwords) or len(set(passwords)) != 3:
            raise ValueError("Provide distinct strong user, auditor and admin passwords")
        if not (1 <= self.capacity <= 1000 and 0 < self.refill <= 100 and 60 <= self.ttl <= 86400):
            raise ValueError("Invalid limits")
        if self.pii_backend not in ("presidio", "regex-demo"):
            raise ValueError("Unknown PII backend")
        if self.mode == "service" and (not self.database_url.startswith("postgresql://") or self.pii_backend != "presidio"):
            raise ValueError("Service mode requires PostgreSQL and Presidio")
        if self.llm_backend not in ("mock", "openai_compatible"):
            raise ValueError("Unknown LLM backend")
        if self.llm_backend == "openai_compatible":
            from urllib.parse import urlparse
            url = urlparse(self.llm_url)
            if url.scheme not in ("http", "https") or not url.hostname or url.username or url.password or not self.llm_model:
                raise ValueError("Configure a fixed trusted LLM URL and model")
            if self.pii_backend != "presidio":
                raise ValueError("Real LLM use requires Presidio")
        return self
