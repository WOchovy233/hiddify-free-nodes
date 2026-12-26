# -*- coding: utf-8 -*-
"""真连验证：起一个临时内核，让流量真正穿过节点访问一次 generate_204。

- 优先用 sing-box（与 Hiddify 内核同源，导出的 outbound JSON 可直接复用）；
- 找不到 sing-box 时依次尝试 HiddifyCore.exe（Hiddify 安装目录自带）；
- 只做单次 HTTP 204 握手级测试，不下载大文件、不测流媒体。
"""
from __future__ import annotations

import concurrent.futures
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Optional

TARGET_HOST = "www.gstatic.com"
TARGET_PORT = 80
TARGET_PATH = "/generate_204"
CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def _base_dirs() -> list[Path]:
    dirs: list[Path] = []
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        dirs.append(Path(meipass))
    here = Path(__file__).resolve().parent
    dirs.append(here)
    dirs.append(here / "vendor" / "sing-box")
    dirs.append(here / "vendor" / "xray")
    if getattr(sys, "frozen", False):
        exe_dir = Path(sys.executable).resolve().parent
        dirs.append(exe_dir)
        dirs.append(exe_dir / "vendor" / "sing-box")
        dirs.append(exe_dir / "vendor" / "xray")
    return dirs


def singbox_binary() -> Optional[Path]:
    env = os.environ.get("SING_BOX_BIN", "")
    if env and Path(env).is_file():
        return Path(env)
    for base in _base_dirs():
        for rel in ("sing-box/sing-box.exe", "sing-box/sing-box", "sing-box.exe", "sing-box"):
            candidate = base / rel
            if candidate.is_file():
                return candidate
    found = shutil.which("sing-box")
    return Path(found) if found else None


def hiddify_core_binary() -> Optional[Path]:
    if os.name != "nt":
        return None
    for base in (r"C:\Program Files\Hiddify", r"C:\Program Files (x86)\Hiddify"):
        candidate = Path(base) / "HiddifyCore.exe"
        if candidate.is_file():
            return candidate
    return None


def core_info() -> tuple[str, Optional[Path]]:
    """返回 (内核类型, 路径)。类型: sing-box / hiddify-core / ''。"""
    sb = singbox_binary()
    if sb:
        return "sing-box", sb
    hc = hiddify_core_binary()
    if hc:
        return "hiddify-core", hc
    return "", None


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _http_get_via_socks(proxy_port: int, host: str, path: str, timeout: float) -> int:
    """通过本地 socks5 发一次 HTTP/1.1 GET，返回状态码。"""
    sock = socket.create_connection(("127.0.0.1", proxy_port), timeout=timeout)
    try:
        sock.settimeout(timeout)
        sock.sendall(b"\x05\x01\x00")
        if sock.recv(2) != b"\x05\x00":
            raise OSError("socks5 handshake rejected")
        name = host.encode("idna")
        sock.sendall(b"\x05\x01\x00\x03" + bytes([len(name)]) + name + TARGET_PORT.to_bytes(2, "big"))
        head = sock.recv(4)
        if len(head) < 4 or head[1] != 0:
            raise OSError("socks5 connect failed")
        atyp = head[3]
        if atyp == 1:
            sock.recv(4)
        elif atyp == 3:
            length = sock.recv(1)[0]
            sock.recv(length)
        elif atyp == 4:
            sock.recv(16)
        sock.recv(2)
        request = (
            "GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0\r\n"
            "Accept: */*\r\nConnection: close\r\n\r\n" % (path, host)
        ).encode("ascii")
        sock.sendall(request)
        buffer = b""
        while b"\r\n" not in buffer:
            chunk = sock.recv(512)
            if not chunk:
                break
            buffer += chunk
        first = buffer.split(b"\r\n", 1)[0].decode("latin1", "replace")
        parts = first.split()
        if len(parts) >= 2 and parts[1].isdigit():
            return int(parts[1])
        return 0
    finally:
        try:
            sock.close()
        except Exception:
            pass


def _build_config(kind: str, outbound: dict, port: int) -> dict:
    tag = str(outbound.get("tag") or "proxy")
    return {
        "log": {"level": "error"},
        "inbounds": [{"type": "socks", "listen": "127.0.0.1", "listen_port": port}],
        "outbounds": [outbound],
        "route": {"final": tag},
    }


def _verify_one(node: dict, kind: str, binary: Path, outbound: dict,
                timeout: float, startup_wait: float = 2.5) -> tuple[bool, str]:
    port = _free_port()
    config = _build_config(kind, outbound, port)
    cfg_path = ""
    proc = None
    try:
        fd, cfg_path = tempfile.mkstemp(suffix=".json", prefix="rc_")
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(config, handle, ensure_ascii=False)
        args = [str(binary), "run", "-c", cfg_path] if kind == "sing-box" else [str(binary), "srun", "-c", cfg_path]
        proc = subprocess.Popen(
            args,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            stdin=subprocess.DEVNULL,
            creationflags=CREATE_NO_WINDOW,
        )
        deadline = time.time() + startup_wait
        ready = False
        while time.time() < deadline:
            if proc.poll() is not None:
                return False, "core_exit"
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                    ready = True
                    break
            except OSError:
                time.sleep(0.05)
        if not ready:
            return False, "core_slow"
        code = _http_get_via_socks(port, TARGET_HOST, TARGET_PATH, timeout)
        if code == 204:
            return True, "204"
        return False, "http_%s" % (code or 0)
    except Exception as exc:
        return False, type(exc).__name__
    finally:
        if proc is not None:
            try:
                proc.kill()
            except Exception:
                pass
        if cfg_path:
            try:
                Path(cfg_path).unlink()
            except Exception:
                pass


def verify_nodes(
    nodes: list[dict],
    outbound_builder: Callable[[dict, str], Optional[dict]],
    log: Optional[Callable[[str], None]] = None,
    workers: int = 8,
    timeout: float = 6.0,
    cancel_event: Optional[threading.Event] = None,
) -> tuple[list[dict], dict[str, int]]:
    """对候选节点做一次真连 204 测试，返回 (通过列表, 结果统计)。"""
    stats = {"total": len(nodes), "passed": 0, "failed": 0, "error": 0, "skipped": 0}
    kind, binary = core_info()
    if not binary:
        stats["skipped"] = len(nodes)
        if log:
            log("未找到真连验证内核（sing-box / HiddifyCore），已跳过真连验证。")
        return list(nodes), stats

    stop = cancel_event or threading.Event()
    passed: list[dict] = []
    lock = threading.Lock()
    done = {"count": 0}

    def task(node: dict) -> bool:
        if stop.is_set():
            return False
        outbound = outbound_builder(node, "proxy")
        if not outbound:
            with lock:
                stats["skipped"] += 1
            return False
        ok, _reason = _verify_one(node, kind, binary, outbound, timeout)
        with lock:
            done["count"] += 1
            stats["passed" if ok else "failed"] += 1
            if ok:
                passed.append(node)
            if log and done["count"] % 50 == 0:
                log("真连验证进度 %d/%d，已通过 %d 个" % (done["count"], len(nodes), stats["passed"]))
        return ok

    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, int(workers))) as executor:
        list(executor.map(task, nodes))
    return passed, stats


def write_snapshot(nodes: list[dict], path: Path, limit: int = 400) -> Optional[Path]:
    """把本机真连通过的节点写到 cn_verified.json（供 Actions 下次优先挑选）。"""
    try:
        stamp = datetime.now().astimezone().isoformat(timespec="seconds")
        items = []
        seen: set[tuple] = set()
        for node in nodes[:limit]:
            key = (str(node.get("server") or ""), int(node.get("port") or 0))
            if not key[0] or not key[1] or key in seen:
                continue
            seen.add(key)
            items.append({
                "server": key[0],
                "port": key[1],
                "type": str(node.get("type") or ""),
                "name": str(node.get("name") or "")[:80],
                "verified_at": stamp,
            })
        payload = {
            "updated": stamp,
            "count": len(items),
            "note": "PC 本地真连验证通过的节点，Actions 会优先保留",
            "endpoints": items,
        }
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        return path
    except Exception:
        return None


def load_snapshot(path: Path, max_age_hours: int = 72) -> frozenset:
    """读取 cn_verified.json，返回仍然有效的 (server, port) 集合。"""
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return frozenset()
    if not isinstance(data, dict):
        return frozenset()
    updated_raw = str(data.get("updated") or "")
    try:
        updated = datetime.fromisoformat(updated_raw)
        if updated.tzinfo is None:
            updated = updated.astimezone()
        age_hours = (datetime.now().astimezone() - updated).total_seconds() / 3600.0
        if age_hours > max_age_hours:
            return frozenset()
    except ValueError:
        pass
    picked: set[tuple[str, int]] = set()
    for item in data.get("endpoints") or []:
        if not isinstance(item, dict):
            continue
        server = str(item.get("server") or "").strip()
        try:
            port = int(item.get("port") or 0)
        except (TypeError, ValueError):
            continue
        if server and port:
            picked.add((server, port))
    return frozenset(picked)
