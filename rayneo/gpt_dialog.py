"""Preview local evidence and review GPT findings without blocking the viewer."""

import json
import os
from html import escape
from pathlib import Path

from PyQt6.QtCore import Qt, QTimer, QUrl
from PyQt6.QtNetwork import QNetworkAccessManager, QNetworkReply, QNetworkRequest
from PyQt6.QtWidgets import (
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QTabWidget,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)

from .gpt_evidence import Redactor
from .job_process import AnalysisProcess, JobSession
from .openai_review import (
    DEFAULT_MODEL,
    OPENAI_URL,
    parse_review,
    request_body,
    request_error,
)


MAX_RESPONSE_BYTES = 256 * 1024


class GptAnalysisWindow(QWidget):
    def __init__(self, parent, request, scope):
        super().__init__(parent, Qt.WindowType.Window)
        self.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        self.setWindowIcon(parent.windowIcon())
        self.setWindowTitle("GPT 分析")
        self.resize(800, 600)
        self._scope = scope
        self._request = request
        self._worker = None
        self._session = JobSession()
        self._closing = False
        self._reply = None
        self._evidence, self._locations = [], {}
        self._network = QNetworkAccessManager(self)

        layout = QVBoxLayout(self)
        self.status = QLabel(f"分析范围  {scope} · 输入问题后筛选日志")
        self.status.setTextFormat(Qt.TextFormat.PlainText)
        layout.addWidget(self.status)
        form = QFormLayout()
        layout.addLayout(form)
        self.key = QLineEdit()
        self.key.setEchoMode(QLineEdit.EchoMode.Password)
        self.key.setPlaceholderText(
            "已配置 OPENAI_API_KEY"
            if os.environ.get("OPENAI_API_KEY")
            else "在本窗口填写，仅本次会话使用"
        )
        self.model = QLineEdit(DEFAULT_MODEL)
        self.model.setMaxLength(100)
        self.question = QLineEdit()
        self.question.setMaxLength(300)
        self.question.setPlaceholderText(
            "必填，例如 14:20 眼镜升级卡在 60%，核对失败环节"
        )
        form.addRow("要分析的问题", self.question)
        form.addRow("OpenAI API Key", self.key)
        form.addRow("模型", self.model)

        self.tabs = QTabWidget()
        self.preview = QPlainTextEdit()
        self.preview.setReadOnly(True)
        self.preview.setUndoRedoEnabled(False)
        self.review = QTextBrowser()
        self.review.setOpenLinks(False)
        self.review.setOpenExternalLinks(False)
        self.review.anchorClicked.connect(self._jump)
        self.tabs.addTab(self.preview, "待发片段")
        self.tabs.addTab(self.review, "GPT 结果")
        layout.addWidget(self.tabs, 1)

        buttons = QHBoxLayout()
        self.prepare = QPushButton("筛选片段")
        self.prepare.setEnabled(False)
        self.prepare.clicked.connect(self._prepare_evidence)
        self.send = QPushButton("发送给 GPT")
        self.send.setObjectName("AnalyzeButton")
        self.send.clicked.connect(self._send)
        self.send.setEnabled(False)
        self.cancel = QPushButton("取消请求")
        self.cancel.setEnabled(False)
        self.cancel.clicked.connect(self._cancel_request)
        close = QPushButton("关闭")
        close.clicked.connect(self.close)
        buttons.addStretch()
        buttons.addWidget(self.prepare)
        buttons.addWidget(self.send)
        buttons.addWidget(self.cancel)
        buttons.addWidget(close)
        layout.addLayout(buttons)
        self.question.textChanged.connect(self._invalidate_preview)
        self.preview.setPlainText("待发片段将在这里显示。")
        self.question.setFocus()

    def _invalidate_preview(self):
        self._evidence, self._locations = [], {}
        self.review.clear()
        self.preview.setPlainText("请按新问题重新筛选片段。")
        self.tabs.setCurrentWidget(self.preview)
        self.send.setEnabled(False)
        self.prepare.setEnabled(bool(self.question.text().strip()))
        self.status.setText(f"分析范围  {self._scope} · 输入问题后筛选日志")

    def _prepare_evidence(self):
        if (self._worker is not None and self._worker.isRunning()) or self._closing:
            return
        focus = Redactor().redact(self.question.text())
        if not focus:
            self.status.setText("请填写复现现象、时间或想核对的日志关键字。")
            return
        self._invalidate_preview()
        self._prepared_question = focus
        self.prepare.setEnabled(False)
        self.question.setEnabled(False)
        self.preview.setPlainText("正在本机按问题筛选日志…")
        self._worker = AnalysisProcess(
            self._session, {**self._request, "question": focus}
        )
        self._worker.progress.connect(self._progress)
        self._worker.finished.connect(self._prepared)
        self._worker.start()

    def _progress(self, _percent, message):
        if not self._closing:
            self.status.setText(message)

    def _prepared(self, data):
        if self._closing:
            return
        self.prepare.setEnabled(True)
        self.question.setEnabled(True)
        if data.get("error") or data.get("cancelled"):
            self.status.setText("未能准备日志片段。可关闭后重新打开 GPT 分析。")
            self.preview.clear()
            return
        self._evidence = data["evidence"]
        self._locations = data["locations"]
        if not self._evidence:
            self.status.setText("当前范围没有可发送的日志片段。")
            self.preview.setPlainText("请选择实际发生问题的时间范围，再打开 GPT 分析。")
            return
        message = f"{len(self._evidence)} 条片段 · {data['focused']} 条命中问题线索"
        if not data["focused"]:
            message = f"{len(self._evidence)} 条通用片段 · 可补充原始报错或日志关键字"
        if data["failed"]:
            message += f" · {data['failed']} 个文件读取失败"
        self.status.setText(message)
        payload = {
            "分析范围": self._scope,
            "问题": self._prepared_question,
            "证据": self._evidence,
        }
        self.preview.setPlainText(json.dumps(payload, ensure_ascii=False, indent=2))
        self.send.setEnabled(True)

    def _send(self):
        if not self._evidence or self._reply is not None or self._closing:
            return
        key = self.key.text().strip() or os.environ.get("OPENAI_API_KEY", "").strip()
        if not key or not key.isascii() or any(char.isspace() for char in key):
            self.status.setText("请填写有效的 OpenAI API Key。")
            self.key.setFocus()
            return
        model = self.model.text().strip() or DEFAULT_MODEL
        request = QNetworkRequest(QUrl(OPENAI_URL))
        request.setRawHeader(b"Authorization", f"Bearer {key}".encode("ascii"))
        request.setHeader(
            QNetworkRequest.KnownHeaders.ContentTypeHeader, "application/json"
        )
        request.setTransferTimeout(90_000)
        request.setAttribute(
            QNetworkRequest.Attribute.RedirectPolicyAttribute,
            QNetworkRequest.RedirectPolicy.ManualRedirectPolicy,
        )
        self._received_bytes = bytearray()
        self._cancelled = False
        self._reply = reply = self._network.post(
            request, request_body(model, self.preview.toPlainText())
        )
        reply.readyRead.connect(self._receive_chunk)
        reply.finished.connect(self._finished)
        self._set_request_pending(True)
        self.review.clear()
        self.status.setText("GPT 正在复核日志…")

    def _set_request_pending(self, pending):
        self.send.setEnabled(not pending)
        self.prepare.setEnabled(not pending)
        self.cancel.setEnabled(pending)
        for field in (self.key, self.model, self.question):
            field.setEnabled(not pending)

    def _receive_chunk(self):
        self._received_bytes.extend(bytes(self._reply.readAll()))
        if len(self._received_bytes) > MAX_RESPONSE_BYTES:
            self._reply.abort()

    def _cancel_request(self):
        if self._reply is not None:
            self._cancelled = True
            self._reply.abort()

    def _finished(self):
        reply, self._reply = self._reply, None
        status = reply.attribute(QNetworkRequest.Attribute.HttpStatusCodeAttribute)
        error = reply.error()
        self._received_bytes.extend(bytes(reply.readAll()))
        reply.deleteLater()
        if self._closing:
            return
        self._set_request_pending(False)
        if self._cancelled:
            self.status.setText("已取消 GPT 请求。")
            return
        if len(self._received_bytes) > MAX_RESPONSE_BYTES:
            self.status.setText("OpenAI 响应过大。可缩小日志范围后重试。")
            return
        if status != 200 or error != QNetworkReply.NetworkError.NoError:
            self.status.setText(request_error(status))
            return
        try:
            findings, missing = parse_review(self._received_bytes, self._locations)
        except ValueError as exc:
            self.status.setText(str(exc))
            return
        parts = []
        for assessment, summary, refs in findings:
            parts.append(f"<p><b>{escape(assessment)}</b>　{escape(summary)}<br>")
            for ref in refs:
                path, line = self._locations[ref]
                label = escape(f"{Path(path).name}:{line + 1}")
                parts.append(f'<a href="evidence:{ref}">{label}</a>　')
            parts.append("</p>")
        if not findings:
            parts.append("<p>发送的片段不足以确认原因。</p>")
        if missing:
            parts.append(f"<p><b>待核对</b>　{escape(missing)}</p>")
        self.review.setHtml("".join(parts))
        self.tabs.setCurrentWidget(self.review)
        self.status.setText("GPT 分析完成 · 点击文件行号核对原文")

    def _jump(self, url):
        ref = url.path()
        if url.scheme() == "evidence" and ref in self._locations:
            window = self.parentWidget()
            window.goto(*self._locations[ref])
            window.activateWindow()

    def closeEvent(self, event):
        self._closing = True
        self.key.clear()
        self._cancel_request()
        if self._worker is not None and self._worker.isRunning():
            self._worker.requestInterruption()
            event.ignore()
            QTimer.singleShot(50, self.close)
            return
        self._session.stop()
        super().closeEvent(event)
