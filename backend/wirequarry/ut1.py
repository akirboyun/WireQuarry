"""Independent UT1 downloads, with read-only fallback to the old combined cache."""
from concurrent.futures import ThreadPoolExecutor

from . import domain_categories as dc, hostlists

CACHE_NAME="ut1-categories.json.gz"


def read_cache(directory):
    return dc.read_cache(directory,CACHE_NAME) or dc.legacy(directory,True)


def refresh(directory):
    def load(pair):
        key, category=pair
        data=hostlists.download_bytes(dc.UT1+key+".tar.gz",2*1024**2)
        rows=list(dc.ut1_entries(key,category,data))
        if not rows:
            raise ValueError("Empty UT1 category "+key)
        return rows
    with ThreadPoolExecutor(max_workers=3) as pool:
        entries=[entry for rows in pool.map(load,dc.UT1_GROUPS.items()) for entry in rows]
    return dc.save(directory,CACHE_NAME,entries)
