"""Bounded, source-linked excerpts prepared locally for local AI review."""

import re
from bisect import bisect_left
from datetime import datetime
from heapq import heappush, heapreplace
from pathlib import Path

from .ingestion import _is_glasses_side_path, scan_text_file
from .log_scan import candidate_lines, trace_time_parser
from .notification_events import notification_header, notification_payload


FAULTS = (
    "fatal exception",
    "fatal signal",
    "sigsegv",
    "sigabrt",
    "stack crashed",
    "hardware error",
    "cbatt",
    "cberror",
    "gatt_conn_",
    "timeout",
    "timed out",
    "permission denied",
    "not authorized",
    "insufficient authentication",
    "failed",
    "rejected",
    "enospc",
    "queue full",
    "malformed",
    "超时",
    "失败",
    "崩溃",
    "权限被拒绝",
)
PHASES = (
    "ancs",
    "notificationsync",
    "notificationmessagehandler",
    "notificationmessageprocessor",
    "glassesnotification",
    "通知",
    "上镜",
    "rnlink",
    "reconnect",
    "disconnect",
    "bond",
    "配对",
    "ble physical connect",
    "blestatus",
    "bluetooth stack",
    "connectgatt",
    "[channelrate]",
)
MARKERS = (*FAULTS, *PHASES, "rssi")
QUOTED_VALUE = r"""(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s,;|}\]]+)"""
IDENTIFIER = re.compile(
    r"""\b(?P<key>device(?:Id|Name|_id|Address)?|peripheral(?:_?Id)?|address|mac|mfiSerial|serial(?:Number)?|sn|IMEI|IMSI|UDID|AndroidId|advertisingId|notification_?(?:UID|ID)|message_?id)["']?\s*[:=]\s*"""
    rf"(?P<value>{QUOTED_VALUE})",
    re.I,
)
PRIVATE_FIELD = re.compile(
    r"""\b(?:phone\s*number|mobile|contact(?:Name)?|user(?:Name|Id)|email|ssid|title|subtitle|body|content|message|api[_ -]?key|access[_ -]?token|refresh[_ -]?token|token|password|secret|cookie|authorization)["']?\s*[:=].*""",
    re.I,
)
ALWAYS_PRIVATE = re.compile(
    r"\bsk-[\w-]{6,}\b|\b[\w.+-]+@[\w.-]+\.[a-z]{2,}\b|"
    r"\b(?:\d{1,3}\.){3}\d{1,3}\b|(?<!\d)1[3-9]\d{9}(?!\d)|"
    r"(?<![\da-f])(?:[\da-f]{2}:){5}[\da-f]{2}(?![\da-f])|"
    r"\b[\da-f]{8}(?:-[\da-f]{4}){3}-[\da-f]{12}\b|\b(?=[\da-f]{12,18}\b)(?=[\da-f]*\d)[\da-f]{12,18}\b|"
    r"\b[a-z0-9]{2}\*{3,}[a-z0-9]{2}\b|\bRayNeo\s+iO-[\w*-]+\b",
    re.I,
)
HTTP_DATA = re.compile(
    r"\[interceptor\.http\]|\b(?:request|response|req)\s+body\s*[:=]", re.I
)
NOT_NOTIFY = re.compile(
    r"(?:timeout|failure|failed|error)\s*[:=]\s*(?:0|nil|null|none|false)\b", re.I
)
QUESTION_GROUPS = (
    (
        ("升级", "更新", "固件", "ota", "upgrade", "firmware"),
        (
            "ota",
            "dfu",
            "upgrade",
            "firmware",
            "flash",
            "checksum",
            "verify image",
            "升级",
            "固件",
            "进度",
        ),
    ),
    (
        ("充电", "电量", "电池", "温度", "发热", "charge", "battery"),
        (
            "charge",
            "charger",
            "battery",
            "thermal",
            "voltage",
            "temperature",
            "电量",
            "充电",
            "温度",
        ),
    ),
    (
        ("播放", "录音", "麦克风", "没声", "音频", "音量", "audio", "mic", "sound"),
        (
            "audio",
            "audiotrack",
            "media",
            "microphone",
            "speaker",
            "codec",
            "aac",
            "pcm",
            "播放",
            "音频",
            "录音",
        ),
    ),
    (
        ("相机", "拍照", "录像", "拍摄", "camera", "video"),
        ("camera", "capture", "video", "encoded", "录像", "相机", "拍照"),
    ),
    (
        ("网络", "同步", "登录", "上传", "下载", "http", "wifi", "network"),
        (
            "http",
            "dns",
            "socket",
            "tls",
            "wifi",
            "wlan",
            "disconnect",
            "download",
            "upload",
            "login",
            "网络",
            "登录",
            "同步",
        ),
    ),
    (
        ("黑屏", "屏幕", "显示", "渲染", "画面", "display", "render"),
        (
            "display",
            "render",
            "surface",
            "graphics",
            "frame",
            "backlight",
            "屏幕",
            "黑屏",
            "渲染",
            "显示",
        ),
    ),
    (
        ("崩溃", "闪退", "卡死", "无响应", "启动", "crash", "anr"),
        (
            "fatal",
            "segfault",
            "sigsegv",
            "sigabrt",
            "exception",
            "watchdog",
            "anr",
            "launch",
            "startup",
            "崩溃",
            "启动",
            "无响应",
        ),
    ),
    (
        ("存储", "容量", "磁盘", "空间", "文件", "storage"),
        (
            "disk",
            "storage",
            "enospc",
            "filesystem",
            "i/o error",
            "write failed",
            "读写",
            "存储",
            "空间",
        ),
    ),
    (
        ("通知", "上镜", "消息", "ancs", "notification"),
        (
            "ancs",
            "notificationsync",
            "notification",
            "上镜",
            "通知",
            "displayed",
            "acknowledged",
            "subscribe",
            "datasource",
        ),
    ),
    (
        ("蓝牙", "回连", "配对", "断连", "断开", "rssi", "ble", "bluetooth", "rnlink"),
        (*PHASES[7:], "rssi", "gatt"),
    ),
)
QUESTION_WORDS = re.compile(
    r"(?<![a-z0-9_.-])(?:[a-z][a-z0-9_.-]{2,50}|[1-9]\d{2,5})(?![a-z0-9_.-])", re.I
)
QUOTED_TERMS = re.compile(r'[「“"]([^」”"\r\n]{2,45})[」”"]')
QUESTION_TIME = re.compile(r"(?<![\d:])([01]?\d|2[0-3]):([0-5]\d)(?::[0-5]\d)?(?!\d)")
QUESTIONS_STOP = re.compile(
    r"请|帮我|为什么|分析|问题|已经|怎么|看看|什么时候|是什么|现在|当前|无法|不能|没有|是否|一下|的时候|异常|失败|卡在"
)
MAX_EVIDENCE_LINES = 56
MAX_EVIDENCE_CHARS = 9_000
MAX_LINE_LENGTH = 300


class Redactor:
    def __init__(self):
        self.aliases = {}

    def alias(self, value):
        key = value.strip("\"'").lower()
        # The same endpoint remains recognizable across lines without sending its ID.
        return self.aliases.setdefault(key, f"标识{len(self.aliases) + 1}")

    def redact(self, line):
        if any(
            mark in line.lower() for mark in ("ancs", "notification", "通知", "上镜")
        ):
            payload = notification_payload(line)
            line = notification_header(line)
            if payload:
                uid = payload.get("notificationUID", payload.get("notificationId"))
                line = f"{line.rstrip(' ,')} notificationUID={uid}"
        if HTTP_DATA.search(line):
            return ""
        line = IDENTIFIER.sub(lambda m: f"{m['key']}={self.alias(m['value'])}", line)
        line = PRIVATE_FIELD.sub("[私密字段已隐藏]", line)
        line = ALWAYS_PRIVATE.sub(lambda m: self.alias(m[0]), line)
        return line.strip()[:MAX_LINE_LENGTH]


def question_clues(question):
    lower = question.lower()
    words = [*QUOTED_TERMS.findall(lower), *QUESTION_WORDS.findall(lower)]
    for triggers, markers in QUESTION_GROUPS:
        if any(trigger in lower for trigger in triggers):
            words.extend(markers)
    # A user can include an exact quoted log term for any project-specific issue.
    fragments = re.findall(r"[\u3400-\u9fff]{2,10}", QUESTIONS_STOP.sub(" ", lower))
    words.extend(fragments)
    return tuple(dict.fromkeys(word.strip() for word in words if word.strip()))[:100]


def _time_near_question(time, minutes):
    if time is None or not minutes:
        return False
    minute_of_day = time.hour * 60 + time.minute
    return any(
        min(abs(minute_of_day - expected), 1440 - abs(minute_of_day - expected)) <= 5
        for expected in minutes
    )


def _collect_file(path, windows, anchors, clues, minutes, quotas):
    parse_time = trace_time_parser(path, windows[0][0].year if windows else None)
    targets = sorted(
        {line for point in anchors for line in range(max(0, point - 2), point + 3)}
    )
    markers = (*MARKERS, *clues)
    focus_pattern = None
    if clues:
        escaped = [
            rf"(?<![a-z0-9]){re.escape(term)}"
            if term.isascii() and len(term) <= 4
            else re.escape(term)
            for term in clues
        ]
        focus_pattern = re.compile("|".join(escaped))

    def scan(stream):
        bins = {kind: [] for kind in quotas}
        base, block = 0, ()
        visited_context = -1

        def remember(kind, number, line, time):
            if windows and (
                time is None or not any(a <= time <= b for a, b in windows)
            ):
                return False
            item = (
                int(_time_near_question(time, minutes)),
                time or datetime.min,
                path,
                number,
                line[:2048],
            )
            bucket = bins[kind]
            if len(bucket) < MAX_EVIDENCE_LINES:
                heappush(bucket, item)
                return True
            if item > bucket[0]:
                heapreplace(bucket, item)
                return True
            return False

        def inspect_batch(start, lines):
            nonlocal base, block
            base, block = start, lines
            end = start + len(lines)
            for number in targets[
                bisect_left(targets, start) : bisect_left(targets, end)
            ]:
                line = lines[number - start]
                remember(
                    "anchor" if number in anchors else "context",
                    number,
                    line,
                    parse_time(line),
                )

        for number, line in candidate_lines(stream, markers, inspect_batch):
            header = notification_header(line)
            if HTTP_DATA.search(header):
                continue
            low = header.lower()
            fault = any(word in low for word in FAULTS) and not NOT_NOTIFY.search(
                header
            )
            focused = focus_pattern and focus_pattern.search(low)
            time = parse_time(line)
            if focused:
                saved = remember(
                    "focus_fault" if fault else "focus", number, line, time
                )
                if saved:
                    left = max(base, number - 1, visited_context + 1)
                    for nearby in range(left, min(base + len(block), number + 2)):
                        if nearby != number:
                            context_line = block[nearby - base]
                            remember(
                                "focus_context",
                                nearby,
                                context_line,
                                parse_time(context_line),
                            )
                    visited_context = number + 1
            elif fault:
                remember("fault", number, line, time)
            elif "rssi" in low:
                remember("rssi", number, line, time)
            elif any(word in low for word in PHASES):
                remember("phase", number, line, time)
        return bins

    return scan_text_file(path, scan)


def prepare_local_ai_evidence(paths, windows, anchors, question, progress):
    clues = question_clues(question)
    minutes = [
        int(hour) * 60 + int(minute) for hour, minute in QUESTION_TIME.findall(question)
    ]
    quotas = {
        "focus_fault": 24,
        "focus": 24,
        "focus_context": 16,
        "anchor": 8,
        "fault": 12,
        "context": 4,
        "phase": 5,
        "rssi": 3,
    }
    bins = {kind: [] for kind in quotas}
    failed = 0
    for i, path in enumerate(paths, 1):
        progress(i, len(paths), Path(path).name)
        try:
            found = _collect_file(
                path, windows, set(anchors.get(path, ())), clues, minutes, quotas
            )
        except OSError:
            failed += 1
            continue
        if found is None:
            continue
        for kind, entries in found.items():
            bins[kind] = sorted((*bins[kind], *entries), reverse=True)[
                :MAX_EVIDENCE_LINES
            ]

    redactor = Redactor()
    selected, seen = [], set()
    selected_chars = 0
    for kind, quota in quotas.items():
        if len(selected) == MAX_EVIDENCE_LINES:
            break
        accepted = 0
        for _, time, path, number, line in bins[kind]:
            key = (path, number)
            if key in seen or not (excerpt := redactor.redact(line)):
                continue
            if selected_chars + len(excerpt) > MAX_EVIDENCE_CHARS:
                continue
            selected.append((time, path, number, excerpt))
            selected_chars += len(excerpt)
            seen.add(key)
            accepted += 1
            if accepted == quota or len(selected) == MAX_EVIDENCE_LINES:
                break

    evidence, locations, sources = [], {}, {}
    for i, (time, path, number, excerpt) in enumerate(sorted(selected), 1):
        evidence_id = f"E{i:02}"
        source_id = sources.setdefault(path, f"日志{len(sources) + 1}")
        origin = "眼镜侧" if _is_glasses_side_path(path) else "手机侧或未标注"
        evidence.append(
            {
                "id": evidence_id,
                "source": source_id,
                "origin": origin,
                "line": number + 1,
                "log": excerpt,
            }
        )
        locations[evidence_id] = (path, number)
    return {
        "evidence": evidence,
        "locations": locations,
        "failed": failed,
    }
