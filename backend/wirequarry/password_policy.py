"""Shared validation for every path that accepts a new password."""
from functools import cache
from hashlib import sha256
from pathlib import Path
from unicodedata import normalize, category

from pydantic import BaseModel, ConfigDict, Field, model_validator
from sqlalchemy import select

from .models import password_policies

MIN_PASSWORD_LENGTH = 15
MAX_PASSWORD_LENGTH = 128
PASSWORD_POLICY_MESSAGE = "Parola 15–128 karakter olmalı."
BLOCKED_PASSWORD_MESSAGE = "Bu parola yaygın kullanılıyor veya kolay tahmin ediliyor. Farklı bir parola seçin."


class PasswordPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)
    minimum: int = Field(default=MIN_PASSWORD_LENGTH, ge=8, le=MAX_PASSWORD_LENGTH)
    maximum: int = Field(default=MAX_PASSWORD_LENGTH, ge=64, le=MAX_PASSWORD_LENGTH)
    uppercase: bool = False
    lowercase: bool = False
    digit: bool = False
    special: bool = False

    @model_validator(mode="after")
    def check_bounds(self):
        if self.minimum > self.maximum:
            raise ValueError("Minimum length exceeds maximum length")
        return self


DEFAULT_POLICY = PasswordPolicy()


def read_policy(conn):
    value = conn.scalar(select(password_policies.c.rules).where(password_policies.c.key == "global"))
    return DEFAULT_POLICY if value is None else PasswordPolicy.model_validate(value)


@cache
def common_passwords():
    path = Path(__file__).with_name("data") / "common_passwords.sha256"
    return frozenset(bytes.fromhex(line) for line in path.read_text(encoding="utf-8").splitlines() if not line.startswith("#"))


def password_problem(password, username="", policy=DEFAULT_POLICY):
    value = normalize("NFC", password)
    if not policy.minimum <= len(value) <= policy.maximum:
        return PASSWORD_POLICY_MESSAGE if policy == DEFAULT_POLICY else "Parola uzunluğu izin verilen aralığın dışında."
    if policy.uppercase and not any(category(c) == "Lu" for c in value):
        return "Parolada en az bir büyük harf olmalı."
    if policy.lowercase and not any(category(c) == "Ll" for c in value):
        return "Parolada en az bir küçük harf olmalı."
    if policy.digit and not any(c.isdecimal() for c in value):
        return "Parolada en az bir rakam olmalı."
    if policy.special and not any(category(c)[0] in "PS" for c in value):
        return "Parolada en az bir özel karakter olmalı."
    candidate = value.casefold()
    if candidate in {username.casefold(), "wirequarrywirequarry"} or sha256(candidate.encode()).digest() in common_passwords():
        return BLOCKED_PASSWORD_MESSAGE
    return None
