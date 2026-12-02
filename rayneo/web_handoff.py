"""Prepare a text attachment and stage it for a browser extension on loopback."""

import json
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from time import monotonic

from .ingestion import scan_text_file
from .local_ai_evidence import prepare_local_ai_evidence
from .log_scan import trace_time_parser


ATTACHMENT_LIMIT = 1_250_000
LINK_LIFETIME = 180
FILENAME = "RayNeo-解压日志.txt"


def _read_blocks(paths, windows, progress):
    blocks, total, failed = [], 0, 0
    for index, path in enumerate(paths, 1):
        name = Path(path).name
        progress(index, len(paths), name)
        header = f"\n===== {name} =====\n"
        available = ATTACHMENT_LIMIT - total - len(header.encode("utf-8"))
        if available <= 0:
            return None
        try:
            if windows:
                parse_time = trace_time_parser(path, windows[0][0].year)

                def scan(stream):
                    lines, used = [], 0
                    for number, text in enumerate(stream, 1):
                        time = parse_time(text)
                        if time is None or not any(a <= time <= b for a, b in windows):
                            continue
                        line = f"[{number}] {text}"
                        used += len(line.encode("utf-8"))
                        if used > available:
                            return False
                        lines.append(line)
                    return "".join(lines)
            else:

                def scan(stream):
                    return stream.read(available + 1)

            body = scan_text_file(path, scan)
        except OSError:
            failed += 1
            continue
        if body is False:
            return None
        if body:
            size = len(body.encode("utf-8"))
            if size > available:
                return None
            block = header + body
            blocks.append(block)
            total += len(block.encode("utf-8"))
    return (
        "".join(blocks),
        ("所选时间范围内的原始日志" if windows else "解压后的完整文本日志"),
        failed,
    )


def prepare_web_bundle(paths, windows, anchors, question, progress):
    if not question.strip():
        raise ValueError("请先填写要分析的问题。")
    blocks = _read_blocks(paths, windows, progress)
    if blocks is None:
        excerpts = prepare_local_ai_evidence(
            paths, windows, anchors, question, progress
        )
        names = excerpts["locations"]
        lines = []
        for row in excerpts["evidence"]:
            path, number = names[row["id"]]
            lines.append(f"{Path(path).name}:{number + 1}  {row['log']}")
        blocks = (
            "\n".join(lines),
            "日志较大，已按问题和范围选取相关原文片段",
            excerpts["failed"],
        )
    text, scope, failed = blocks
    if not text.strip():
        raise ValueError("当前范围内没有可转入的文本日志。")
    if failed:
        scope += f"，其中 {failed} 个文件读取失败"
    return {
        "filename": FILENAME,
        "attachment": f"取样说明：{scope}\n{text}",
        "question": (
            f"{question.strip()}\n\n附上 RayNeo 日志。{scope}。"
            "请引用能核对的文件名和日志原文，有行号时一并引用。区分已证实的原因和需要补证据的地方。"
        ),
        "scope": scope,
    }


class HandoffBridge:
    """One-use, time-limited capability; all other requests get an empty 404."""

    def __init__(self):
        self._lock = threading.Lock()
        self._server = None
        self._token = ""
        self._body = b""
        self._deadline = 0.0
        self._status = "idle"

    def stage(self, bundle):
        if self._server is None:
            bridge = self

            class Handler(BaseHTTPRequestHandler):
                def log_message(self, *_):
                    pass

                def _send(self, status, body=b""):
                    self.send_response(status)
                    self.send_header("Content-Type", "application/json; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("Cache-Control", "no-store")
                    self.end_headers()
                    if body:
                        try:
                            self.wfile.write(body)
                        except OSError:
                            pass

                def do_GET(self):
                    data = bridge.take(self.path)
                    self._send(200, data) if data else self._send(404)

                def do_POST(self):
                    self._send(204 if bridge.ack(self.path) else 404)

            self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
            threading.Thread(target=self._server.serve_forever, daemon=True).start()
        body = json.dumps(bundle, ensure_ascii=False, separators=(",", ":")).encode(
            "utf-8"
        )
        with self._lock:
            self._token = secrets.token_urlsafe(32)
            self._body = body
            self._deadline = monotonic() + LINK_LIFETIME
            self._status = "waiting"
            return (
                f"https://chatgpt.com/#rayneo={self._server.server_port}.{self._token}"
            )

    def _expire(self):
        if self._token and monotonic() >= self._deadline:
            self._token = ""
            self._body = b""
            self._status = "expired"

    def take(self, path):
        with self._lock:
            self._expire()
            if (
                not self._token
                or path != f"/handoff/{self._token}"
                or self._status != "waiting"
            ):
                return b""
            self._status = "reading"
            body, self._body = self._body, b""
            return body

    def ack(self, path):
        with self._lock:
            self._expire()
            if not self._token or self._status != "reading":
                return False
            prefix = f"/handoff/{self._token}/"
            if not path.startswith(prefix):
                return False
            answer = path.removeprefix(prefix)
            if answer not in ("ready", "incomplete"):
                return False
            self._status = answer
            self._token = ""
            return True

    def status(self):
        with self._lock:
            self._expire()
            return self._status

    def clear(self):
        with self._lock:
            self._token = ""
            self._body = b""
            self._status = "idle"

    def close(self):
        self.clear()
        if self._server is not None:
            server, self._server = self._server, None

            # shutdown can wait for the request loop, so keep it off the GUI thread.
            def stop():
                server.shutdown()
                server.server_close()

            threading.Thread(target=stop, daemon=True).start()
