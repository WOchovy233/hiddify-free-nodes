# -*- coding: utf-8 -*-
"""IP 真实入口国家检测（放在最终地理标签校正之前）。

节点能不能用，首先取决于它的入口 IP 在哪里。这个模块只做一件事：
判断入口 IP 是否位于中国大陆（CN），供上层在导出前剔除。

判定口径：
- DB-IP Lite 离线库给出第一票；
- 允许联网时，用 ip-api.com 批量接口给出第二票；
- 离线库和 ip-api 都查不到时，再用 ipwho.is / ip.sb / ipinfo.io 逐个兜底；
- 任一来源为 CN -> drop_cn；
- 没有 CN，且来源出现 HK / MO / TW -> keep_hmotw，明确保留；
- 其它已定位国家 -> keep；
- 完全查不到 -> unknown，由上层保留并计数，避免网络接口故障时误杀整批节点。

这里只负责入口国家判定；最终节点名称的国家校正仍由 app.apply_geo_correction 完成。
"""

from __future__ import annotations

import concurrent.futures
import ipaddress
import json
import threading
import time
import urllib.request
from dataclasses import dataclass, field
from typing import Iterable, Optional

import geoip

MAINLAND_CODE = "CN"
KEEP_CODES = frozenset({"HK", "MO", "TW"})
IP_API_BATCH_URL = "http://ip-api.com/batch?fields=status,countryCode,query"
# 备用网站按顺序尝试，任一成功就停止，避免对同一 IP 重复请求。
SINGLE_PROVIDERS: tuple[tuple[str, str], ...] = (
    ("ipwho.is", "https://ipwho.is/{ip}"),
    ("ip.sb", "https://api.ip.sb/geoip/{ip}"),
    ("ipinfo.io", "https://ipinfo.io/{ip}/json"),
)
# ip-api 批量接口免费额度为 15 次/分钟，每次最多 100 个 IP，留出余量。
DEFAULT_BATCH_PAUSE = 4.3
MAX_FALLBACK_IPS = 200


def normalize_country_code(value: object) -> str:
    """只接受两位字母 ISO 国家/地区代码。"""
    text = str(value or "").strip().upper()
    if len(text) == 2 and text.isalpha():
        return text
    return ""


def normalize_ip(value: object) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return ""


@dataclass
class EntryInspection:
    """一个入口 IP 的多来源检测结果。"""

    ip: str
    sources: dict[str, str] = field(default_factory=dict)
    verdict: str = "unknown"

    @property
    def is_mainland(self) -> bool:
        return self.verdict == "drop_cn"

    @property
    def is_hmotw(self) -> bool:
        return self.verdict == "keep_hmotw"

    @property
    def countries(self) -> set[str]:
        return set(self.sources.values())


def _fetch_json(url: str, timeout: float, data: Optional[bytes] = None) -> object:
    headers = {
        "User-Agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
        ),
        "Accept": "application/json",
    }
    if data is not None:
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(url, data=data, headers=headers, method="POST" if data is not None else "GET")
    with urllib.request.urlopen(request, timeout=timeout) as response:
        raw = response.read(262144)
    return json.loads(raw.decode("utf-8", errors="replace"))


def _extract_country(payload: object) -> str:
    if not isinstance(payload, dict):
        return ""
    if payload.get("success") is False:
        return ""
    for key in ("country_code", "countryCode", "country"):
        code = normalize_country_code(payload.get(key))
        if code:
            return code
    return ""


def lookup_ip_api_batch(
    ips: Iterable[str],
    timeout: float = 8.0,
    pause: float = DEFAULT_BATCH_PAUSE,
    cancel_event: Optional[threading.Event] = None,
) -> dict[str, str]:
    """ip-api.com 批量查询；每批 100 个，按免费额度限速。"""
    wanted: list[str] = []
    seen: set[str] = set()
    for item in ips:
        ip = normalize_ip(item)
        if ip and ip not in seen:
            seen.add(ip)
            wanted.append(ip)
    result: dict[str, str] = {}
    if not wanted:
        return result
    for index in range(0, len(wanted), 100):
        if cancel_event is not None and cancel_event.is_set():
            break
        if index:
            if cancel_event is not None:
                if cancel_event.wait(pause):
                    break
            else:
                time.sleep(pause)
        batch = wanted[index:index + 100]
        try:
            payload = _fetch_json(
                IP_API_BATCH_URL,
                timeout=timeout,
                data=json.dumps(batch).encode("utf-8"),
            )
        except Exception:
            continue
        if not isinstance(payload, list):
            continue
        for row in payload:
            if not isinstance(row, dict) or row.get("status") != "success":
                continue
            ip = normalize_ip(row.get("query"))
            code = normalize_country_code(row.get("countryCode"))
            if ip and code:
                result[ip] = code
    return result


def lookup_single_country(ip: str, timeout: float = 5.0) -> tuple[str, str]:
    """备用网站逐个查询，返回 (来源名, 国家码)；全部失败返回 ("", "")。"""
    for name, template in SINGLE_PROVIDERS:
        try:
            payload = _fetch_json(template.format(ip=ip), timeout=timeout)
        except Exception:
            continue
        code = _extract_country(payload)
        if code:
            return name, code
    return "", ""


def inspect_entry_ips(
    ips: Iterable[str],
    allow_online: bool = True,
    timeout: float = 8.0,
    pause: float = DEFAULT_BATCH_PAUSE,
    cancel_event: Optional[threading.Event] = None,
) -> dict[str, EntryInspection]:
    """批量检测入口 IP；返回按规范化 IP 索引的结果。"""
    wanted: list[str] = []
    seen: set[str] = set()
    for item in ips:
        ip = normalize_ip(item)
        if ip and ip not in seen:
            seen.add(ip)
            wanted.append(ip)
    if not wanted:
        return {}

    offline: dict[str, str] = {}
    for ip in wanted:
        offline[ip] = normalize_country_code(geoip.lookup(ip))

    online: dict[str, str] = {}
    fallback: dict[str, tuple[str, str]] = {}
    if allow_online:
        online = lookup_ip_api_batch(wanted, timeout=timeout, pause=pause, cancel_event=cancel_event)
        missing = [
            ip for ip in wanted
            if not offline.get(ip) and not online.get(ip)
        ][:MAX_FALLBACK_IPS]
        if missing and (cancel_event is None or not cancel_event.is_set()):
            workers = max(1, min(10, len(missing)))
            with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
                futures = {
                    executor.submit(lookup_single_country, ip, min(5.0, timeout)): ip
                    for ip in missing
                }
                for future in concurrent.futures.as_completed(futures):
                    if cancel_event is not None and cancel_event.is_set():
                        break
                    ip = futures[future]
                    try:
                        provider, code = future.result()
                    except Exception:
                        provider, code = "", ""
                    if provider and code:
                        fallback[ip] = (provider, code)

    inspections: dict[str, EntryInspection] = {}
    for ip in wanted:
        sources: dict[str, str] = {}
        if offline.get(ip):
            sources["dbip"] = offline[ip]
        if online.get(ip):
            sources["ip-api"] = online[ip]
        if fallback.get(ip):
            provider, code = fallback[ip]
            sources[provider] = code
        codes = set(sources.values())
        if not offline.get(ip) and (online.get(ip) or fallback.get(ip)):
            # 供后面的地理标签校正直接复用，减少对在线接口的重复请求。
            geoip.remember_lookup(ip, online.get(ip) or fallback[ip][1])
        if MAINLAND_CODE in codes:
            verdict = "drop_cn"
        elif codes & KEEP_CODES:
            verdict = "keep_hmotw"
        elif codes:
            verdict = "keep"
        else:
            verdict = "unknown"
        inspections[ip] = EntryInspection(ip=ip, sources=sources, verdict=verdict)
    return inspections
