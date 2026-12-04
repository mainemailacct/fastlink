import json
import os
import threading

_lock = threading.Lock()
_cache = {}
_mtime = None
PATH = None

DEFAULTS = {
    "mode": "redirect",
    "target": "https://example.com/",
    "theme": "document",
    "difficulty": 19,
    "min_age": 0,
    "title": "Secure document",
    "brand": "Document Cloud",
    "note": "You have received a shared document.",
    "file_name": "Document.pdf",
    "file_meta": "PDF",
    "enabled": True,
}


def configure(path):
    global PATH
    PATH = path


def _load():
    global _mtime, _cache
    try:
        stat = os.stat(PATH)
    except OSError:
        return
    if _mtime == stat.st_mtime and _cache:
        return
    try:
        with open(PATH, "r", encoding="utf-8") as fh:
            raw = json.load(fh)
    except (OSError, ValueError):
        return
    if not isinstance(raw, dict):
        return
    with _lock:
        _cache = {k: v for k, v in raw.items() if isinstance(v, dict)}
        _mtime = stat.st_mtime


def get(slug):
    _load()
    cfg = dict(DEFAULTS)
    base = _cache.get("default")
    if base:
        cfg.update(base)
    specific = _cache.get(slug)
    if specific:
        cfg.update(specific)
    return cfg


def slugs():
    _load()
    return sorted(_cache.keys())


def raw():
    _load()
    return json.loads(json.dumps(_cache))


def _read_disk():
    try:
        with open(PATH, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        data = {}
    return {k: v for k, v in data.items() if isinstance(v, dict)} if isinstance(data, dict) else {}


def save(raw_dict):
    data = {k: v for k, v in raw_dict.items() if isinstance(v, dict)}
    tmp = PATH + ".tmp"
    with _lock:
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, ensure_ascii=False)
            fh.write("\n")
        os.replace(tmp, PATH)
        _cache.clear()
        _cache.update(data)


def put(slug, cfg):
    _load()
    data = _read_disk()
    data[slug] = cfg
    save(data)
    return data[slug]


def delete(slug):
    _load()
    data = _read_disk()
    if slug not in data:
        return False
    del data[slug]
    save(data)
    return True
