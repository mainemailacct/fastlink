import ipaddress
import os
import threading

_lock = threading.Lock()
_v4 = []
_v6 = []
_loaded = False
_mtime = None


def _load(path):
    global _loaded, _mtime, _v4, _v6
    try:
        stat = os.stat(path)
    except OSError:
        _loaded = True
        return
    if _loaded and _mtime == stat.st_mtime:
        return
    v4, v6 = [], []
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            try:
                net = ipaddress.ip_network(line, strict=False)
            except ValueError:
                continue
            (v4 if net.version == 4 else v6).append(net)
    with _lock:
        _v4, _v6 = v4, v6
        _loaded = True
        _mtime = stat.st_mtime


def is_scanner_ip(ip, path):
    if not ip:
        return False
    _load(path)
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    nets = _v4 if addr.version == 4 else _v6
    return any(addr in net for net in nets)
