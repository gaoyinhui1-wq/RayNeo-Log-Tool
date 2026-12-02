"""One-time model setup and automatic analysis results in the main window."""

from html import escape
from pathlib import Path

from PyQt6.QtCore import Qt, QTimer, QUrl, pyqtSignal
from PyQt6.QtGui import QDesktopServices
from PyQt6.QtWidgets import (
    QDialog,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QSizePolicy,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)

from .job_process import AnalysisProcess, JobSession
from .local_ai_service import OLLAMA_PORT


class LocalAiPanel(QWidget):
    rerun_requested = pyqtSignal()
    jump_requested = pyqtSignal(str, int)
    result_ready = pyqtSignal()

    def __init__(self, parent, settings):
        super().__init__(parent)
        self.settings = settings
        self.enabled = settings.value("local_ai/enabled", False, type=bool)
        self.question = settings.value("local_ai/question", "", type=str)
        self._session = JobSession()
        self.worker = None
        self._pending = None
        self._state = None
        self._epoch = 0
        self._last_scope = None
        self._locations = {}
        self._closed = False
        self._setup = None
        self.has_logs = False

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        controls = QHBoxLayout()
        controls.setContentsMargins(4, 2, 4, 2)
        settings_button = QPushButton("设置")
        settings_button.clicked.connect(self.open_settings)
        self.rerun = QPushButton("重新分析")
        self.rerun.clicked.connect(self.rerun_requested)
        self.stop = QPushButton("停止")
        self.stop.clicked.connect(self._stop)
        self.status = QLabel()
        self.status.setTextFormat(Qt.TextFormat.PlainText)
        self.status.setSizePolicy(
            QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred
        )
        for widget in (settings_button, self.rerun, self.stop):
            controls.addWidget(widget)
        controls.addWidget(self.status, 1)
        layout.addLayout(controls)

        self.review = QTextBrowser()
        self.review.setOpenLinks(False)
        self.review.setOpenExternalLinks(False)
        self.review.anchorClicked.connect(self._jump)
        layout.addWidget(self.review, 1)
        self.reset(False)

    def _buttons(self):
        self.rerun.setEnabled(self.enabled and self.has_logs and self._state is None)
        self.stop.setEnabled(self._state == "local_ai")

    def message(self, text):
        self.status.setText(text)
        self.status.setToolTip(text)

    def reset(self, has_logs):
        if self._state == "local_ai":
            self._cancel()
        self.has_logs = has_logs
        self._last_scope = None
        self._locations = {}
        self.review.clear()
        if self.enabled:
            self.message("等待日志解析完成…" if has_logs else "导入日志后自动分析。")
        else:
            self.message("首次点「设置」启用，之后导入日志即自动分析。")
        self._buttons()

    def _cancel(self):
        self._epoch += 1
        self._pending = self._state = None
        if self.worker is not None and self.worker.isRunning():
            self.worker.requestInterruption()
        self._buttons()

    def _stop(self):
        self._cancel()
        self.message("本次分析已停止。")

    def shutdown(self):
        self._closed = True
        self._cancel()
        self._session.stop()

    def _queue(self, operation, request):
        self._cancel()
        self._state = operation
        self._pending = {"operation": operation, "port": OLLAMA_PORT, **request}
        self._buttons()
        self._launch()

    def _launch(self):
        if self._pending is None or self._closed:
            return
        if self.worker is not None and self.worker.isRunning():
            QTimer.singleShot(50, self._launch)
            return
        request, self._pending = self._pending, None
        epoch = self._epoch
        self.worker = AnalysisProcess(self._session, request)
        self.worker.progress.connect(lambda _percent, text: self._progress(epoch, text))
        self.worker.finished.connect(lambda data: self._finished(epoch, data))
        self.worker.start()

    def run(self, request, key, force=False):
        if not self.enabled or self._closed or self._state == "local_ai_setup":
            return
        if not force and self._last_scope == key:
            return
        self._last_scope = key
        self._locations = {}
        self.review.clear()
        self.message("正在准备本地 AI 分析…")
        self._queue("local_ai", {**request, "question": self.question})

    def _progress(self, epoch, text):
        if epoch != self._epoch:
            return
        if self._state == "local_ai_setup":
            self._setup_status.setText(text)
        else:
            self.message(text)

    def _finished(self, epoch, data):
        if epoch != self._epoch:
            return
        operation, self._state = self._state, None
        self._buttons()
        if operation == "local_ai_setup":
            self.setup_enable.setEnabled(True)
            self.setup_question.setEnabled(True)
            if not data.get("configured"):
                self._setup_status.setText(data.get("error") or "启用未完成，可重试。")
                return
            self.enabled = True
            self.question = self.setup_question.text().strip()
            self.settings.setValue("local_ai/enabled", True)
            self.settings.setValue("local_ai/question", self.question)
            self._setup.accept()
            self.reset(self.has_logs)
            self.rerun_requested.emit()
            return
        if data.get("cancelled") or data.get("error"):
            self.message(data.get("error") or "本次分析已停止。")
            return

        self._locations = data["locations"]
        parts = []
        for finding in data["findings"]:
            parts.append(
                f"<p><b>{escape(finding['assessment'])}</b>　{escape(finding['summary'])}<br>"
            )
            for ref in finding["evidence_ids"]:
                path, line = self._locations[ref]
                label = escape(f"{Path(path).name}:{line + 1}")
                parts.append(f'<a href="evidence:{ref}">{label}</a>　')
            parts.append("</p>")
        if not parts:
            parts.append("<p>现有日志不足以确认原因。</p>")
        if data["missing"]:
            parts.append(f"<p><b>待核对</b>　{escape(data['missing'])}</p>")
        self.review.setHtml("".join(parts))
        message = "本地 AI 分析完成"
        if self._locations:
            message += " · 点行号查看原文"
        if data.get("failed"):
            message += f" · {data['failed']} 个文件读取失败"
        self.message(message)
        self.result_ready.emit()

    def _jump(self, url):
        if url.scheme() == "evidence" and url.path() in self._locations:
            self.jump_requested.emit(*self._locations[url.path()])

    def open_settings(self):
        if self._setup is None:
            self._build_settings()
        if not self._setup.isVisible():
            self.setup_question.setText(self.question)
            self._setup_status.setText(
                "首次下载 Qwen3 4B，约 2.5 GB。启用后导入日志即可自动分析。"
            )
            self.setup_enable.setEnabled(True)
            self.setup_question.setEnabled(True)
        self.setup_disable.setEnabled(self.enabled)
        self._setup.show()
        self._setup.raise_()

    def _build_settings(self):
        dialog = QDialog(self)
        self._setup = dialog
        dialog.setWindowTitle("本地 AI 设置")
        dialog.resize(520, 145)
        dialog.finished.connect(self._settings_closed)
        layout = QVBoxLayout(dialog)
        self._setup_status = QLabel()
        self._setup_status.setTextFormat(Qt.TextFormat.PlainText)
        self._setup_status.setWordWrap(True)
        layout.addWidget(self._setup_status)
        form = QFormLayout()
        self.setup_question = QLineEdit()
        self.setup_question.setMaxLength(300)
        self.setup_question.setPlaceholderText("选填，留空时查找最有证据的异常")
        form.addRow("默认分析问题", self.setup_question)
        layout.addLayout(form)
        buttons = QHBoxLayout()
        install = QPushButton("安装 Ollama")
        install.clicked.connect(
            lambda: QDesktopServices.openUrl(
                QUrl("https://ollama.com/download/windows")
            )
        )
        self.setup_enable = QPushButton("启用自动分析")
        self.setup_enable.setObjectName("AnalyzeButton")
        self.setup_enable.clicked.connect(self._enable)
        self.setup_disable = QPushButton("停用")
        self.setup_disable.clicked.connect(self._disable)
        close = QPushButton("关闭")
        close.clicked.connect(dialog.reject)
        buttons.addWidget(install)
        buttons.addStretch()
        for widget in (self.setup_enable, self.setup_disable, close):
            buttons.addWidget(widget)
        layout.addLayout(buttons)

    def _enable(self):
        self.setup_enable.setEnabled(False)
        self.setup_question.setEnabled(False)
        self._setup_status.setText("正在检查本机 Ollama…")
        self._queue("local_ai_setup", {})

    def _disable(self):
        self._cancel()
        self.enabled = False
        self.settings.setValue("local_ai/enabled", False)
        self.reset(self.has_logs)
        self._setup.reject()

    def _settings_closed(self):
        if self._state == "local_ai_setup":
            self._cancel()
            self.message("本地 AI 设置已关闭。")
