# -*- coding: utf-8 -*-
"""借助内置 Xray 内核真连测速：TTFB + 吞吐，用于挑出能流畅看 1080P 的节点。"""
from __future__ import annotations

import json
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Optional

TTFB_HOST = "www.youtube.com"
TTFB_PATH = "/generate_204"
SPEED_HOST = "speed.cloudflare.com"
SPEED_PATH = "/__down?bytes=5000000"


def xray_binary() -> Optional[Path]:
    cands = []
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        cands.append(Path(meipass) / "xray" / "xray.exe")
    here = Path(__file__).resolve().parent
    cands.append(here / "vendor" / "xray" / "xray.exe")
    for c in cands:
        if c.exists():
            return c
    return None

def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _socks_connect(proxy_port: int, host: str, port: int, timeout: float) -> socket.socket:
    sock = socket.create_connection(("127.0.0.1", proxy_port), timeout=timeout)
    sock.settimeout(timeout)
    sock.sendall(b"\x05\x01\x00")
    if sock.recv(2) != b"\x05\x00":
        raise OSError("socks5 handshake rejected")
    name = host.encode("idna")
    sock.sendall(b"\x05\x01\x00\x03" + bytes([len(name)]) + name + port.to_bytes(2, "big"))
    head = sock.recv(4)
    if len(head) < 4 or head[1] != 0:
        raise OSError("socks5 connect failed")
    atyp = head[3]
    if atyp == 1:
        sock.recv(4)
    elif atyp == 3:
        sock.recv(sock.recv(1)[0])
    elif atyp == 4:
        sock.recv(16)
    sock.recv(2)
    return sock


def _timed_get(proxy_port: int, host: str, path: str, timeout: float, limit: int) -> tuple:
    started = time.perf_counter()
    raw = _socks_connect(proxy_port, host, 443, timeout)
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    tls = ctx.wrap_socket(raw, server_hostname=host)
    req = "GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nConnection: close\r\n\r\n" % (path, host)
    tls.sendall(req.encode())
    first = None
    total = 0
    while True:
        if time.perf_counter() - started > timeout:
            break
        chunk = tls.recv(65536)
        if not chunk:
            break
        if first is None:
            first = time.perf_counter()
        total += len(chunk)
        if limit and total >= limit:
            break
    try:
        tls.close()
    except Exception:
        pass
    elapsed = time.perf_counter() - started
    ttfb = (first - started) * 1000.0 if first else 0.0
    return ttfb, total, elapsed

def _stream_settings(node: dict) -> dict:
    network = str(node.get("network") or "tcp").lower()
    if network not in ("ws", "grpc", "h2", "tcp", "httpupgrade", "xhttp"):
        network = "tcp"
    security = "none"
    if node.get("reality-opts"):
        security = "reality"
    elif node.get("tls"):
        security = "tls"
    ss = {"network": network, "security": security}
    sni = str(node.get("servername") or "")
    if security in ("tls", "reality"):
        tls_set = {}
        if sni:
            tls_set["serverName"] = sni
        fp = str(node.get("client-fingerprint") or "")
        if fp:
            tls_set["fingerprint"] = fp
        if security == "tls":
            ss["tlsSettings"] = tls_set
        else:
            real = node.get("reality-opts") or {}
            ss["realitySettings"] = {
                "serverName": sni or str(real.get("server-name") or ""),
                "publicKey": str(real.get("public-key") or ""),
                "shortId": str(real.get("short-id") or ""),
                "fingerprint": fp or "chrome",
            }
    if network == "ws":
        ws = node.get("ws-opts") or {}
        ws_set = {"path": str(ws.get("path") or "/")}
        headers = ws.get("headers")
        if isinstance(headers, dict) and headers:
            ws_set["headers"] = {str(k): str(v) for k, v in headers.items()}
        ss["wsSettings"] = ws_set
    elif network == "grpc":
        grpc = node.get("grpc-opts") or {}
        ss["grpcSettings"] = {"serviceName": str(grpc.get("grpc-service-name") or "")}
    elif network == "xhttp":
        xh = node.get("xhttp-opts") or {}
        xs = {"path": str(xh.get("path") or "/")}
        if xh.get("host"):
            xs["host"] = str(xh.get("host"))
        if xh.get("mode"):
            xs["mode"] = str(xh.get("mode"))
        ss["xhttpSettings"] = xs
    elif network in ("h2", "httpupgrade"):
        ss["network"] = "h2" if network == "h2" else "httpupgrade"
    return ss

def outbound_for(node: dict) -> Optional[dict]:
    """把内部节点 dict 转成 Xray 的出站配置；不支持的协议返回 None。"""
    kind = str(node.get("type") or "").lower()
    host = str(node.get("server") or "")
    port = int(node.get("port") or 0)
    if not host or not port:
        return None
    ss = _stream_settings(node)
    if kind == "vmess":
        return {"protocol": "vmess", "settings": {"vnext": [{
            "address": host, "port": port,
            "users": [{"id": str(node.get("uuid") or ""), "alterId": int(node.get("alterId") or 0),
                       "security": str(node.get("cipher") or "auto")}]}]}, "streamSettings": ss}
    if kind == "vless":
        user = {"id": str(node.get("uuid") or ""),
                "encryption": str(node.get("encryption") or "none")}
        flow = str(node.get("flow") or "")
        if flow:
            user["flow"] = flow
        return {"protocol": "vless", "settings": {"vnext": [{
            "address": host, "port": port, "users": [user]}]}, "streamSettings": ss}
    if kind == "trojan":
        return {"protocol": "trojan", "settings": {"servers": [{
            "address": host, "port": port, "password": str(node.get("password") or "")}]},
            "streamSettings": ss}
    if kind == "ss":
        return {"protocol": "shadowsocks", "settings": {"servers": [{
            "address": host, "port": port, "method": str(node.get("cipher") or ""),
            "password": str(node.get("password") or "")}]}}
    return None

def probe_node(node: dict, xray_path: Path, ttfb_timeout: float = 3.0,
               speed_timeout: float = 12.0, speed_bytes: int = 5000000) -> dict:
    """启动一个临时 Xray 实例，测量该节点的 TTFB 与下载吞吐。"""
    result = {"status": "failed", "ttfb_ms": 0, "mbps": 0.0, "error": ""}
    outbound = outbound_for(node)
    if outbound is None:
        result["status"] = "skipped"
        result["error"] = "unsupported protocol"
        return result
    port = _free_port()
    cfg = {
        "log": {"loglevel": "none"},
        "inbounds": [{"listen": "127.0.0.1", "port": port, "protocol": "socks",
                      "settings": {"udp": False}}],
        "outbounds": [outbound],
    }
    cfg_path = None
    proc = None
    try:
        fd, cfg_path = tempfile.mkstemp(suffix=".json")
        with open(fd, "w", encoding="utf-8") as fh:
            json.dump(cfg, fh)
        proc = subprocess.Popen([str(xray_path), "run", "-c", cfg_path],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        deadline = time.time() + 3.0
        while time.time() < deadline:
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                    break
            except OSError:
                time.sleep(0.1)
        else:
            result["error"] = "xray start timeout"
            return result
        ttfb, _, _ = _timed_get(port, TTFB_HOST, TTFB_PATH, ttfb_timeout, 4096)
        result["ttfb_ms"] = int(ttfb)
        if ttfb <= 0:
            result["error"] = "ttfb fail"
            return result
        ttfb2, total, elapsed = _timed_get(port, SPEED_HOST, SPEED_PATH, speed_timeout, speed_bytes)
        result["ttfb_ms"] = int(ttfb2)
        if total > 0 and elapsed > 0:
            result["mbps"] = round(total * 8.0 / elapsed / 1e6, 2)
            result["status"] = "tested"
        else:
            result["error"] = "no data"
    except Exception as exc:
        result["error"] = str(exc)[:120]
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
    return result

def grade_for(mbps: float, ttfb_ms: int) -> str:
    if mbps >= 10 and ttfb_ms <= 1500:
        return "A"
    if mbps >= 5 and ttfb_ms <= 2500:
        return "B"
    if mbps >= 2:
        return "C"
    return "D"


def run_stream_probe(records, top_n: int, log, cancel_event=None, workers: int = 4) -> dict:
    """对前 top_n 个节点做真连测速，结果写回 record.stream_* 字段。"""
    import concurrent.futures

    xray = xray_binary()
    if xray is None:
        log("未找到 Xray 内核，跳过流媒体测速。")
        return {"tested": 0, "skipped": 0}
    targets = [r for r in records if outbound_for(r.node) is not None][: max(1, int(top_n))]
    skipped = len(records[: max(1, int(top_n))]) - len(targets)
    if not targets:
        log("没有可用于测速的节点协议，已跳过。")
        return {"tested": 0, "skipped": skipped}
    log("流媒体测速：开始，共 %d 个节点，并发 %d。" % (len(targets), workers))
    done = {"n": 0}

    def task(record):
        if cancel_event is not None and cancel_event.is_set():
            return
        res = probe_node(record.node, xray)
        record.stream_status = res["status"]
        record.stream_ttfb_ms = res["ttfb_ms"]
        record.stream_mbps = res["mbps"]
        if res["status"] == "tested":
            record.stream_grade = grade_for(res["mbps"], res["ttfb_ms"])
        done["n"] += 1
        if done["n"] % 10 == 0:
            log("流媒体测速进度 %d/%d" % (done["n"], len(targets)))

    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        list(pool.map(task, targets))
    good = sum(1 for r in targets if getattr(r, "stream_grade", "") in ("A", "B"))
    log("流媒体测速完成：达标 %d 个，未达标 %d 个，跳过 %d 个。"
        % (good, len(targets) - good, skipped))
    return {"tested": len(targets), "skipped": skipped, "good": good}
