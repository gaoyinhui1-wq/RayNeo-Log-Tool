"""Isolated CPU jobs: the GUI never executes diagnostic/search regexes."""

import json
import os
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime
from pathlib import Path

from PyQt6.QtCore import QThread, pyqtSignal


class JobCancelled(Exception):
    pass


def encode(value):
    if isinstance(value, datetime):
        return {"__rayneo_datetime__": value.isoformat()}
    raise TypeError(type(value).__name__)


def decode(value):
    if set(value) == {"__rayneo_datetime__"}:
        return datetime.fromisoformat(value["__rayneo_datetime__"])
    return value


class JobSession:
    def __init__(self):
        self.process = None
        self._serial = threading.Lock()
        self._state = threading.Lock()
        self._cancelled = False
        self._transport = None
        self.generation = 0

    def stop(self):
        with self._state:
            self._cancelled = True
            self.generation += 1
            process, self.process = self.process, None
            transport, self._transport = self._transport, None
        self._dispose(process, transport)

    @staticmethod
    def _dispose(process, transport):
        if process is not None or transport is not None:
            if process is not None and process.poll() is None:
                try:
                    process.kill()
                except OSError:
                    pass

            def reap():
                if process is not None:
                    process.wait()
                if transport:
                    folder, sender, receiver = transport
                    sender.close()
                    receiver.close()
                    folder.cleanup()

            threading.Thread(target=reap, daemon=True).start()

    def _start(self, generation):
        folder = tempfile.TemporaryDirectory(prefix="rayneo_jobs_")
        root = Path(folder.name)
        (root / "response.jsonl").touch()
        sender = (root / "request.jsonl").open("w", encoding="utf-8", buffering=1)
        # Read bytes until a whole JSON record arrives. A writer can stop in the
        # middle of a Chinese/emoji UTF-8 sequence before its next flush.
        receiver = (root / "response.jsonl").open("rb")
        command = (
            [sys.executable, "--job-service", str(root)]
            if getattr(sys, "frozen", False)
            else [
                sys.executable,
                str(Path(__file__).resolve().parents[1] / "RayNeo_Log_Tool.py"),
                "--job-service",
                str(root),
            ]
        )
        command.extend(["--parent-pid", str(os.getpid())])
        kwargs = (
            {"creationflags": subprocess.CREATE_NO_WINDOW} if os.name == "nt" else {}
        )
        try:
            process = subprocess.Popen(
                command,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                **kwargs,
            )
        except Exception:
            sender.close()
            receiver.close()
            folder.cleanup()
            raise
        transport = folder, sender, receiver
        with self._state:
            if generation == self.generation:
                self.process, self._transport = process, transport
                return process
        self._dispose(process, transport)
        raise JobCancelled()

    def execute(self, request, progress=None, generation=None):
        with self._serial:
            with self._state:
                expected = self.generation if generation is None else generation
                if expected != self.generation:
                    raise JobCancelled()
                self._cancelled = False
                process = self.process
            if process is None or process.poll() is not None:
                self._dispose(process, self._transport)
                process = self._start(expected)
            try:
                with self._state:
                    if expected != self.generation:
                        raise JobCancelled()
                    sender, receiver = self._transport[1:]
                sender.write(
                    json.dumps(request, ensure_ascii=False, default=encode) + "\n"
                )
                sender.flush()
                pending = b""
                while True:
                    if expected != self.generation:
                        raise JobCancelled()
                    line = receiver.readline()
                    if not line:
                        if process.poll() is None:
                            time.sleep(0.025)
                            continue
                        if self._cancelled:
                            raise JobCancelled()
                        raise RuntimeError(
                            f"后台任务退出（代码 {process.poll()}）；可重新分析或缩小日志范围。"
                        )
                    pending += line
                    if not pending.endswith(b"\n"):
                        continue
                    message = json.loads(pending, object_hook=decode)
                    pending = b""
                    if message.get("kind") == "progress":
                        if progress:
                            progress(message["value"], message["message"])
                    elif message.get("kind") == "result":
                        return message["data"]
            except (OSError, ValueError) as exc:
                if self._cancelled:
                    raise JobCancelled() from exc
                raise


class AnalysisProcess(QThread):
    progress = pyqtSignal(int, str)
    finished = pyqtSignal(object)

    def __init__(self, session, request):
        super().__init__()
        self.session, self.request = session, request
        self._generation = session.generation

    def requestInterruption(self):
        super().requestInterruption()
        self.session.stop()

    def run(self):
        try:
            self.finished.emit(
                self.session.execute(self.request, self.progress.emit, self._generation)
            )
        except JobCancelled:
            self.finished.emit({"cancelled": True})
        except Exception as exc:
            self.finished.emit({"error": str(exc)})


class SearchProcess(QThread):
    completed = pyqtSignal(object)
    failed = pyqtSignal(str)

    def __init__(self, paths, query, regex, case_sensitive, keyword_mode="single"):
        super().__init__()
        self.session = JobSession()
        self._generation = self.session.generation
        self.request = {
            "operation": "filter",
            "paths": list(paths),
            "query": query,
            "regex": regex,
            "case_sensitive": case_sensitive,
            "keyword_mode": keyword_mode,
        }

    def requestInterruption(self):
        super().requestInterruption()
        self.session.stop()

    def run(self):
        directory = None
        try:
            from .filter_results import DiskMatchRows
            from .matching import SearchSpec

            result = self.session.execute(self.request, generation=self._generation)
            if result.get("error"):
                raise RuntimeError(result["error"])
            directory = tempfile.TemporaryDirectory(prefix="rayneo_filter_")
            os.replace(result["database"], Path(directory.name, "matches.sqlite"))
            rows = DiskMatchRows(
                directory,
                result["count"],
                result["files"],
                SearchSpec(**result["spec"]),
                result["skipped"],
            )
            directory = None
            self.completed.emit(rows)
        except JobCancelled:
            self.completed.emit([])
        except Exception as exc:
            self.failed.emit(str(exc))
        finally:
            self.session.stop()
            if directory is not None:
                directory.cleanup()


class FindProcess(QThread):
    completed = pyqtSignal(object)

    def __init__(
        self, path, query, offset, regex, case_sensitive, paged=False, escaped=False
    ):
        super().__init__()
        self.session = JobSession()
        self._generation = self.session.generation
        self.path = path
        self.request = {
            "operation": "find",
            "path": path,
            "query": query,
            "offset": offset,
            "regex": regex,
            "case_sensitive": case_sensitive,
            "paged": paged,
            "escaped": escaped,
        }

    def requestInterruption(self):
        super().requestInterruption()
        self.session.stop()

    def run(self):
        try:
            data = self.session.execute(self.request, generation=self._generation)
            self.completed.emit((self.path, data.get("match"), data.get("error")))
        except JobCancelled:
            self.completed.emit((self.path, None, "已取消"))
        except Exception as exc:
            self.completed.emit((self.path, None, str(exc)))
        finally:
            self.session.stop()


def serve(directory):
    """Private JSON files also work in a Windows windowed executable."""
    if "--parent-pid" in sys.argv:
        parent_pid = int(sys.argv[sys.argv.index("--parent-pid") + 1])

        def watch_parent():
            if os.name == "nt":
                import ctypes
                from ctypes import wintypes

                kernel = ctypes.WinDLL("kernel32", use_last_error=True)
                kernel.OpenProcess.argtypes = [
                    wintypes.DWORD,
                    wintypes.BOOL,
                    wintypes.DWORD,
                ]
                kernel.OpenProcess.restype = wintypes.HANDLE
                kernel.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
                kernel.CloseHandle.argtypes = [wintypes.HANDLE]
                handle = kernel.OpenProcess(0x00100000, False, parent_pid)
                if handle:
                    try:
                        if kernel.WaitForSingleObject(handle, 0xFFFFFFFF) == 0:
                            os._exit(0)
                    finally:
                        kernel.CloseHandle(handle)
            else:
                while os.getppid() == parent_pid:
                    time.sleep(0.5)
                os._exit(0)

        threading.Thread(target=watch_parent, daemon=True).start()
    prepared = None
    fingerprint = None
    diagnosis_signature = None
    diagnosis_cache = {}
    table_signature = None

    def send(kind, **data):
        print(
            json.dumps({"kind": kind, **data}, ensure_ascii=False, default=encode),
            flush=True,
            file=output_stream,
        )

    def source_signature(paths):
        from .text import file_revision

        stamps = []
        for path in paths:
            try:
                stamp = file_revision(path)
            except OSError:
                stamp = None
            stamps.append((path, stamp))
        return tuple(stamps)

    def progress_callback(verb):
        last_update = 0.0

        def update(index, count, name):
            nonlocal last_update
            now = time.monotonic()
            if now - last_update >= 0.15:
                last_update = now
                send(
                    "progress",
                    value=10 + int(85 * (index - 1) / count),
                    message=f"{verb} {name}（{index}/{count}）",
                )

        return update

    root = Path(directory)
    input_stream = (root / "request.jsonl").open("rb")
    output_stream = (root / "response.jsonl").open("a", encoding="utf-8", buffering=1)
    pending = b""
    while True:
        line = input_stream.readline()
        if not line:
            time.sleep(0.025)
            continue
        pending += line
        if not pending.endswith(b"\n"):
            continue
        line, pending = pending, b""
        try:
            request = json.loads(line, object_hook=decode)
            operation = request.pop("operation")
            if operation == "versions":
                from .log_scan import read_versions

                send("result", data={"device_info": read_versions(request["paths"])})
            elif operation == "web_handoff":
                from .diagnosis import analysis_windows
                from .web_handoff import prepare_web_bundle

                data = prepare_web_bundle(
                    request["paths"],
                    analysis_windows(**request["scope"]),
                    request["anchors"],
                    request["question"],
                    progress_callback("准备网页版附件"),
                )
                send("result", data=data)
            elif operation in {"local_ai_setup", "local_ai"}:
                from .diagnosis import analysis_windows
                from .local_ai_service import install_model, review_logs

                def local_progress(value, message):
                    send("progress", value=value, message=message)

                if operation == "local_ai_setup":
                    data = install_model(request["port"], local_progress)
                else:
                    data = review_logs(
                        request,
                        analysis_windows(**request["scope"]),
                        local_progress,
                        progress_callback("筛选本地 AI 片段"),
                    )
                send("result", data=data)
            elif operation == "log_tables":
                from .log_tables import read_log_tables

                paths = request["paths"]
                signature = source_signature(paths)
                tables = read_log_tables(paths, progress_callback("读取日志"))
                table_signature = signature
                send("result", data={"tables": tables})
            elif operation == "diagnose":
                from . import rules
                from .diagnosis import analysis_windows, diagnose, diagnosis_report
                from .log_tables import LogTables, read_log_tables

                started = time.monotonic()
                rules.RULES_PATH = Path(request["rules_path"])
                try:
                    rules.reload_external_rules()
                except Exception as exc:
                    send("result", data={"error": f"异常规则文件错误：{exc}"})
                    continue
                paths = list(dict.fromkeys(request["paths"]))
                signature = source_signature(paths)
                changed = (
                    diagnosis_signature is not None and diagnosis_signature != signature
                )
                if diagnosis_signature != signature:
                    diagnosis_signature = signature
                    diagnosis_cache.clear()
                windows = analysis_windows(
                    request["issue_times"],
                    request["window_minutes"],
                    request["analysis_mode"],
                    request["range_start"],
                    request["range_end"],
                )
                auxiliary = set(request.get("auxiliary_paths", ()))
                log_paths = [path for path in paths if path not in auxiliary]
                log_signature = tuple(
                    entry for entry in signature if entry[0] not in auxiliary
                )
                notification_only = request["analysis_mode"] == "通知异常"
                key = (
                    windows,
                    rules.RULES_SIGNATURE,
                    tuple(log_paths),
                    notification_only,
                )
                refresh_tables = (
                    request.get("refresh_tables") or table_signature != log_signature
                )
                table_data = None
                cached = diagnosis_cache.get(key)
                if cached is None:
                    locations = []
                    tables = LogTables() if refresh_tables else None
                    conclusions, errors, trace = diagnose(
                        log_paths,
                        windows,
                        rules.DISABLED_RULE_NAMES,
                        progress_callback("分析"),
                        rules.EXTERNAL_RULES,
                        locations=locations,
                        log_tables=tables,
                        notification_only=notification_only,
                    )
                    if tables is not None:
                        table_data = tables.result(errors)
                    cached = conclusions, locations, errors, trace
                    if len(diagnosis_cache) >= 8:
                        diagnosis_cache.pop(next(iter(diagnosis_cache)))
                    diagnosis_cache[key] = cached
                    reused = False
                else:
                    reused = True
                if refresh_tables:
                    if table_data is None:
                        table_data = read_log_tables(
                            log_paths, progress_callback("读取日志")
                        )
                    table_signature = log_signature
                conclusions, locations, errors, link_trace = cached
                devices = request.get("device_info") or {}
                report = diagnosis_report(conclusions, devices, errors, link_trace)
                send(
                    "result",
                    data={
                        "source_changed": changed,
                        "file_paths": paths,
                        "analyzed_file_count": len(log_paths),
                        "report_text": report,
                        "tables": table_data,
                        "incidents": locations,
                        "device_info": devices,
                        "analysis_errors": errors,
                        "analysis_seconds": time.monotonic() - started,
                        "reused_cache": reused,
                        "prepared_payload": {"process_token": os.getpid()},
                    },
                )
            elif operation == "analysis":
                from . import rules
                from .analysis_worker import WorkerThread
                from .ingestion import collect_input_files

                rules.RULES_PATH = Path(request.pop("rules_path"))
                paths = request["paths"]
                stamped = collect_input_files(
                    [paths] if isinstance(paths, str) else paths
                )
                signature = tuple(
                    (p, Path(p).stat().st_size, Path(p).stat().st_mtime_ns)
                    for p in stamped
                    if Path(p).is_file()
                )
                worker = WorkerThread(
                    **request, prepared=prepared if signature == fingerprint else None
                )
                outcome = []
                worker.progress.connect(
                    lambda value, message: send(
                        "progress", value=value, message=message
                    )
                )
                worker.finished.connect(outcome.append)
                worker.run()
                data = outcome[0] if outcome else {"error": "后台任务未返回结果"}
                if not data.get("error"):
                    data["source_changed"] = (
                        fingerprint is not None and signature != fingerprint
                    )
                    prepared = data.pop("prepared_payload")
                    fingerprint = signature
                    data["file_paths"] = list(data.pop("files_content"))
                    report = data.get("report_text", "")
                    report_file = root / f"report_{time.monotonic_ns()}.txt"
                    report_file.write_text(report, encoding="utf-8")
                    data["report_path"] = str(report_file)
                    data["report_truncated"] = len(report) > 100000
                    data["report_text"] = report[:100000]
                    data["incident_count_total"] = len(data.get("incidents", []))
                    data["persistent_count"] = sum(
                        x.get("status") == "持续未恢复"
                        for x in data.get("incidents", [])
                    )
                    # The table needs locations/status, not repeated raw evidence
                    # blocks. Full evidence remains in the exported report.
                    fields = {
                        "name",
                        "file",
                        "full_path",
                        "line",
                        "time",
                        "level",
                        "status",
                        "channel",
                        "device_id",
                        "cause_code",
                        "custom_analysis",
                        "confidence",
                    }
                    data["incidents"] = [
                        {k: v for k, v in item.items() if k in fields}
                        for item in data.get("incidents", [])[:20000]
                    ]
                    data["prepared_payload"] = {"process_token": os.getpid()}
                    # Keep bulk text/index caches in the worker, never duplicate
                    # all imported logs or reports in the GUI process.
                    data["reports"] = {}
                    data["point_results"] = []
                send("result", data=data)
            elif operation == "filter":
                from dataclasses import asdict

                from .filter_results import write_filter_results
                from .matching import SearchSpec

                paths = request.pop("paths")
                destination = root / "matches.sqlite"
                spec = SearchSpec(**request)
                count, files, skipped = write_filter_results(destination, paths, spec)
                send(
                    "result",
                    data={
                        "count": count,
                        "files": files,
                        "spec": asdict(spec),
                        "skipped": skipped,
                        "database": str(destination),
                    },
                )
            elif operation == "find":
                import re

                from .ingestion import (
                    escaped_binary_preview,
                    read_text_file,
                    scan_text_file,
                )

                pattern = re.compile(
                    request["query"]
                    if request["regex"]
                    else re.escape(request["query"]),
                    0 if request["case_sensitive"] else re.I,
                )
                if request.get("paged"):

                    def find_paged(stream):
                        fallback = None
                        start = 0
                        for row, line in enumerate(stream):
                            match = pattern.search(line)
                            if match and fallback is None:
                                fallback = (
                                    start + match.start(),
                                    match.end() - match.start(),
                                    row,
                                    match.start(),
                                )
                            offset = request["offset"] - start
                            if offset <= len(line):
                                hit = pattern.search(line, max(0, offset))
                                if hit:
                                    return (
                                        start + hit.start(),
                                        hit.end() - hit.start(),
                                        row,
                                        hit.start(),
                                    )
                            start += len(line)
                        return fallback

                    match = scan_text_file(request["path"], find_paged) or (-1, 0)
                else:
                    content = (
                        escaped_binary_preview(request["path"])
                        if request.get("escaped")
                        else read_text_file(request["path"]) or ""
                    )
                    hit = pattern.search(content, request["offset"]) or pattern.search(
                        content
                    )
                    match = (hit.start(), hit.end() - hit.start()) if hit else (-1, 0)
                send(
                    "result",
                    data={"match": match},
                )
            else:
                raise ValueError("未知后台任务")
        except Exception as exc:
            send("result", data={"error": f"{type(exc).__name__}: {exc}"})
    return 0
