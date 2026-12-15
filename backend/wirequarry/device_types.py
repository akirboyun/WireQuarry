from hashlib import sha256
from typing import Annotated, Literal
from unicodedata import normalize

from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import func, select

from .models import device_type_registry
from .search_text import fold

BUILTIN_LABELS = {
    "router": ("Yönlendirici", "Router"),
    "phone": ("Telefon", "Phone"),
    "iot": ("IoT", "IoT"),
    "server": ("Sunucu", "Server"),
    "pc": ("Bilgisayar", "Computer"),
    "unknown": ("Bilinmiyor", "Unknown", "Tanımlanamayan", "Unidentified"),
}
TypeKey = Annotated[str, Field(min_length=1, max_length=48)]


class DeviceTypeDefinition(BaseModel):
    model_config = ConfigDict(extra="forbid")
    language: Literal["tr", "en"] = "tr"
    name: Annotated[str, Field(max_length=80)] | None = None
    name_en: Annotated[str, Field(max_length=80)] | None = None

    @field_validator("name", "name_en", mode="before")
    @classmethod
    def clean_label(cls, value):
        return normalize("NFC", value.strip()) if isinstance(value, str) else value

class DeviceTypeVisibility(BaseModel):
    model_config = ConfigDict(extra="forbid")
    archived: bool


class BulkType(BaseModel):
    model_config = ConfigDict(extra="forbid")
    custom_type: TypeKey | None


class SelectedDeviceTypes(BulkType):
    device_ids: Annotated[list[Annotated[int, Field(ge=1)]], Field(min_length=1, max_length=1000)]


class FilteredDeviceTypes(BulkType):
    token: Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]
    excluded_ids: set[Annotated[int, Field(ge=1, le=2**63-1)]] = Field(default_factory=set, max_length=50000)


def selection_snapshot(session_id, rows):
    digest = sha256(f"{session_id}\n".encode())
    for row in sorted(rows, key=lambda item: item["id"]):
        digest.update(f'{row["id"]}:{row["custom_type"] or ""}\n'.encode())
    return {"count": len(rows), "token": digest.hexdigest()}


def catalog(conn):
    builtin = [dict(key=key, name=labels[0], name_en=labels[1], builtin=True, archived=False)
               for key, labels in BUILTIN_LABELS.items()]
    t = device_type_registry
    display_name = func.coalesce(func.nullif(t.c.name, ""), t.c.name_en)
    custom = conn.execute(select(t).order_by(t.c.archived, func.lower(display_name), t.c.key)).mappings()
    return [*builtin, *({**item, "builtin": False} for item in custom)]


def name_conflicts(conn, definition, current_key=None):
    names = {fold(name) for name in (definition.name, definition.name_en) if name}
    if any(names.intersection(map(fold, labels)) for labels in BUILTIN_LABELS.values()):
        return True
    t = device_type_registry.c
    statement = select(t.name, t.name_en)
    if current_key is not None:
        statement = statement.where(t.key != current_key)
    return any(fold(name) in names or fold(name_en) in names for name, name_en in conn.execute(statement))
