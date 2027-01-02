# -*- coding: utf-8 -*-
"""IP 归属地查询：优先离线 DB-IP Lite 数据库，查不到时回退 ip-api.com 批量接口。

离线库文件默认放在程序目录的 geoip/dbip-country-lite.mmdb；
带外置库时优先用它，没有则用打包进 exe 的副本。

数据来源声明：
- 离线库：DB-IP Lite（https://db-ip.com，CC BY 4.0）
- 备用离线库：Loyalsoldier GeoIP（MaxMind GeoLite2 数据，CC BY-SA 4.0）
- 在线兜底：ip-api.com 免费接口
"""

from __future__ import annotations

import gzip
import io
import ipaddress
import json
import os
import sys
import tempfile
import threading
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

DB_FILENAME = "dbip-country-lite.mmdb"
DB_URL = "https://download.db-ip.com/free/dbip-country-lite-{month}.mmdb.gz"
# GitHub 托管的 GeoIP 镜像：GitHub Actions 访问不了 db-ip.com 时兜底。
# Loyalsoldier 的 Country.mmdb 覆盖完整（P3TERX 的镜像实测缺很多网段，已弃用）。
GEOLITE2_CDN_URL = "https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/Country.mmdb"
GEOLITE2_RAW_URL = "https://raw.githubusercontent.com/Loyalsoldier/geoip/release/Country.mmdb"
DB_MAX_AGE_DAYS = 30
ONLINE_BATCH_URL = "http://ip-api.com/batch?fields=status,countryCode,query"

# 常见 CDN / anycast 网段：这些 IP 的地理位置不可靠，调用方应跳过地理校正。
CLOUDFLARE_NETWORKS = (
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
    "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
    "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22", "1.1.1.0/24", "1.0.0.0/24",
)
OTHER_CDN_NETWORKS = (
    # Fastly
    "151.101.0.0/16", "199.232.0.0/16", "23.235.32.0/20", "43.249.72.0/22",
    "103.244.50.0/24", "103.245.222.0/23", "104.156.80.0/20", "146.75.0.0/16",
    "167.82.0.0/17", "172.111.64.0/18", "185.31.16.0/22", "199.27.72.0/21",
    # Amazon CloudFront
    "13.32.0.0/15", "13.224.0.0/14", "52.84.0.0/15", "54.230.0.0/16",
    "54.239.128.0/18", "64.252.64.0/18", "99.84.0.0/16", "143.204.0.0/16",
    "204.246.164.0/22", "205.251.192.0/19",
    # Akamai
    "23.32.0.0/11",
    # Google 前端（anycast）
    "142.250.0.0/15", "172.217.0.0/16", "216.58.192.0/19",
)
CDN_NETWORKS = tuple(
    ipaddress.ip_network(net) for net in CLOUDFLARE_NETWORKS + OTHER_CDN_NETWORKS
)
CLOUDFLARE_RANGES = tuple(ipaddress.ip_network(net) for net in CLOUDFLARE_NETWORKS)

_lock = threading.Lock()
_reader = None
_reader_path: Optional[Path] = None
_reader_mtime = 0.0
_reader_handle = None
_cache: dict[str, str] = {}
_update_thread: Optional[threading.Thread] = None


def _root_dir() -> Path:
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


def bundled_dir() -> Optional[Path]:
    base = getattr(sys, "_MEIPASS", "")
    return Path(base) / "geoip" if base else None


def writable_dir() -> Path:
    """离线库的存放目录：程序目录优先，不可写时退回用户目录。"""
    candidates = [_root_dir() / "geoip"]
    local = os.environ.get("LOCALAPPDATA")
    if local:
        candidates.append(Path(local) / "NodeHunter" / "geoip")
    for path in candidates:
        try:
            path.mkdir(parents=True, exist_ok=True)
            probe = path / ".write_test"
            probe.write_text("x", encoding="utf-8")
            probe.unlink()
            return path
        except OSError:
            continue
    return Path(tempfile.gettempdir()) / "NodeHunter" / "geoip"


def db_candidates() -> list[Path]:
    paths: list[Path] = [writable_dir() / DB_FILENAME]
    if getattr(sys, "frozen", False):
        paths.append(_root_dir() / DB_FILENAME)
    base = bundled_dir()
    if base:
        paths.append(base / DB_FILENAME)
    paths.append(Path.cwd() / "geoip" / DB_FILENAME)
    unique: list[Path] = []
    for path in paths:
        if path not in unique:
            unique.append(path)
    return unique


def _reader_for(path: Path):
    global _reader, _reader_path, _reader_mtime, _reader_handle
    try:
        mtime = path.stat().st_mtime
    except OSError:
        return None
    with _lock:
        if _reader is not None and _reader_path == path and mtime == _reader_mtime:
            return _reader
        try:
            import maxminddb
        except ImportError:
            return None
        # maxminddb 的 C 扩展不接受含中文的绝对路径，必须传已打开的文件对象。
        handle = None
        try:
            handle = path.open("rb")
            reader = maxminddb.open_database(handle)
        except Exception:
            if handle is not None:
                try:
                    handle.close()
                except OSError:
                    pass
            _reader = None
            return None
        if _reader_handle is not None:
            try:
                _reader_handle.close()
            except OSError:
                pass
        _reader = reader
        _reader_path = path
        _reader_mtime = mtime
        _reader_handle = handle
        return _reader


def available_db() -> Optional[Path]:
    for path in db_candidates():
        try:
            if path.is_file() and path.stat().st_size > 1024:
                return path
        except OSError:
            continue
    return None


def lookup(ip: str) -> str:
    """返回两字母国家代码；查不到返回空字符串。"""
    text = str(ip or "").strip()
    if not text:
        return ""
    with _lock:
        if text in _cache:
            return _cache[text]
    path = available_db()
    code = ""
    if path is not None:
        reader = _reader_for(path)
        if reader is not None:
            try:
                data = reader.get(text)
            except Exception:
                data = None
            if isinstance(data, dict):
                country = data.get("country")
                if isinstance(country, dict):
                    code = str(country.get("iso_code") or "").strip().upper()
    # Loyalsoldier 等聚合库对特殊网段会返回 GOOGLE/CLOUDFLARE 这类分类名，
    # 只接受两位 ISO 国家码，其余交给在线接口。
    if len(code) != 2 or not code.isalpha():
        code = ""
    if code:
        with _lock:
            _cache[text] = code
    return code


def remember_lookup(ip: str, code: str) -> None:
    """把在线接口刚得到的国家码写入进程内缓存，避免后续地理校正重复请求。"""
    text = str(ip or "").strip()
    value = str(code or "").strip().upper()
    if not text or len(value) != 2 or not value.isalpha():
        return
    with _lock:
        _cache[text] = value


def cdn_kind(ip: str) -> str:
    """判断 IP 属于哪类 CDN：Cloudflare 返回 CF，其它 CDN/anycast 返回 CDN，否则空串。"""
    try:
        addr = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return ""
    if any(addr in net for net in CLOUDFLARE_RANGES):
        return "CF"
    if any(addr in net for net in CDN_NETWORKS):
        return "CDN"
    return ""


def is_cdn(ip: str) -> bool:
    return bool(cdn_kind(ip))


def online_lookup(ips: list[str], timeout: float = 8.0) -> dict[str, str]:
    """ip-api.com 批量查询，每批最多 100 个；失败返回空字典。"""
    result: dict[str, str] = {}
    for start in range(0, len(ips), 100):
        batch = ips[start:start + 100]
        try:
            req = urllib.request.Request(
                ONLINE_BATCH_URL,
                data=json.dumps(batch).encode("utf-8"),
                headers={"Content-Type": "application/json", "User-Agent": "NodeHunter/geo"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                payload = json.loads(resp.read().decode("utf-8", errors="replace"))
        except Exception:
            continue
        if not isinstance(payload, list):
            continue
        for row in payload:
            if not isinstance(row, dict) or row.get("status") != "success":
                continue
            ip = str(row.get("query") or "")
            code = str(row.get("countryCode") or "").strip().upper()
            if ip and len(code) == 2:
                result[ip] = code
                with _lock:
                    _cache[ip] = code
    return result


def _db_sources() -> list[str]:
    """按优先级返回离线库下载地址：DB-IP 当月/上月，失败再用 GeoLite2 镜像。"""
    now = datetime.now(timezone.utc)
    urls: list[str] = []
    for offset in range(0, 2):
        year, month = now.year, now.month - offset
        while month <= 0:
            month += 12
            year -= 1
        urls.append(DB_URL.format(month=f"{year}-{month:02d}"))
    urls.append(GEOLITE2_CDN_URL)
    urls.append(GEOLITE2_RAW_URL)
    return urls


def _fetch_database(url: str, timeout: float) -> Optional[bytes]:
    """下载数据库；自动识别 gzip 压缩包和原始 .mmdb。"""
    try:
        req = urllib.request.Request(url, headers={
            # 部分站点会对陌生 UA 直接返回 403，这里用常见浏览器 UA。
            "User-Agent": (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
            ),
            "Accept": "*/*",
        })
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = resp.read()
    except Exception:
        return None
    if not data or len(data) < 1024 * 1024:
        return None
    if data[:2] == b"\x1f\x8b":
        try:
            return gzip.GzipFile(fileobj=io.BytesIO(data)).read()
        except OSError:
            return None
    return data


def update_database(target_dir: Optional[Path] = None, timeout: float = 25.0) -> Optional[Path]:
    """依次尝试 DB-IP（当月/上月）和 GeoLite2 镜像，成功后原子替换离线库。"""
    dest_dir = target_dir or writable_dir()
    try:
        dest_dir.mkdir(parents=True, exist_ok=True)
    except OSError:
        return None

    tmp = dest_dir / (DB_FILENAME + ".tmp")
    for url in _db_sources():
        raw = _fetch_database(url, timeout)
        if not raw:
            continue
        try:
            tmp.write_bytes(raw)
            import maxminddb
            with tmp.open("rb") as handle:
                maxminddb.open_database(handle).close()
        except Exception:
            try:
                tmp.unlink()
            except OSError:
                pass
            continue
        tmp.replace(dest_dir / DB_FILENAME)
        return dest_dir / DB_FILENAME
    return None


def ensure_updated(max_age_days: int = DB_MAX_AGE_DAYS) -> Optional[Path]:
    """库缺失或过期时尝试更新；已是最新则直接返回。"""
    path = available_db()
    if path is not None:
        try:
            age_days = (time.time() - path.stat().st_mtime) / 86400.0
        except OSError:
            age_days = 999.0
        if age_days <= max_age_days:
            return path
    return update_database() or path


def auto_update_async(max_age_days: int = DB_MAX_AGE_DAYS) -> None:
    """后台检查并更新离线库，不阻塞主流程。"""
    global _update_thread
    with _lock:
        if _update_thread is not None and _update_thread.is_alive():
            return
        _update_thread = threading.Thread(
            target=ensure_updated, kwargs={"max_age_days": max_age_days},
            name="GeoIpUpdate", daemon=True,
        )
        _update_thread.start()


if __name__ == "__main__":
    target = ensure_updated(0)
    print("db:", target if target else "download failed")
    sample = ["8.8.8.8", "1.1.1.1", "54.169.200.246", "138.2.73.238"]
    for item in sample:
        print(item, lookup(item), "cdn" if is_cdn(item) else "")
