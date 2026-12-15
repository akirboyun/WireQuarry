from datetime import datetime
from functools import lru_cache
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError


@lru_cache(maxsize=64)
def search_zone(name):
    try:
        return ZoneInfo(name)
    except (ValueError, ZoneInfoNotFoundError):
        return None


@lru_cache(maxsize=16384)
def _time_text(second, name):
    zone = search_zone(name)
    if zone is None:
        return ""
    try:
        value = datetime.fromtimestamp(second, zone)
    except (ValueError, OverflowError, OSError):
        return ""
    clock_12 = f"{value.hour % 12 or 12:02}:{value.minute:02}:{value.second:02} {'AM' if value.hour < 12 else 'PM'}"
    return f"{value:%Y-%m-%d %H:%M:%S} {clock_12}"


def time_text(stamp, name):
    return _time_text(int(stamp // 1), name) if stamp is not None else ""


@lru_cache(maxsize=4096)
def bytes_text(size):
    if size is None:
        return ""
    unit = 0
    while unit < 3 and size >= 1024 ** (unit + 1):
        unit += 1
    suffix = ("B", "KB", "MB", "GB")[unit]
    divisor = 1024 ** unit
    tenths = (size * 10 + divisor // 2) // divisor
    whole, fraction = divmod(tenths, 10)
    english = f"{whole:,}" + (f".{fraction}" if fraction else "")
    turkish = english.translate(str.maketrans(".,", ",."))
    return f"{size} {english} {suffix} {turkish} {suffix}"


def fold(value):
    return str(value).casefold().replace("i\u0307", "i").replace("ı", "i") if value is not None else ""


def register_search_functions(db):
    db.create_function("wire_time", 2, time_text, deterministic=True)
    db.create_function("wire_bytes", 1, bytes_text, deterministic=True)
    db.create_function("wire_fold", 1, fold, deterministic=True)
