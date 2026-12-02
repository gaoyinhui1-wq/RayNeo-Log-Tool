"""Turn the question and already unpacked logs into a ChatGPT web draft."""

import sys
from pathlib import Path
from time import monotonic

from PyQt6.QtCore import Qt, QTimer, QUrl
from PyQt6.QtGui import QDesktopServices
from PyQt6.QtWidgets import (
    QCheckBox,
    QDialog,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QVBoxLayout,
)

from .job_process import AnalysisProcess, JobSession
from .web_handoff import HandoffBridge


def extension_directory():
    root = (
        Path(sys.executable).parent
        if getattr(sys, "frozen", False)
        else Path(__file__).resolve().parents[1]
    )
    return root / "chatgpt-extension"


class WebHandoffDialog(QDialog):
    def __init__(self, parent):
        super().__init__(parent)
        self.setWindowTitle("转入 ChatGPT 网页")
        self.resize(570, 175)
        self.worker = None
        self._session = JobSession()
        self._bridge = HandoffBridge()
        self._generation = 0
        self._request = None
        self._current = None
        self._timer = QTimer(self)
        self._timer.setInterval(400)
        self._timer.timeout.connect(self._poll)
        self.finished.connect(self._dismissed)

        layout = QVBoxLayout(self)
        self.scope = QLabel()
        layout.addWidget(self.scope)
        self.question = QLineEdit()
        self.question.setMaxLength(400)
        self.question.setPlaceholderText(
            "填写要分析的问题，例如 14:20 眼镜升级卡在 60%"
        )
        self.question.setAccessibleName("要分析的问题")
        layout.addWidget(self.question)
        self.current_only = QCheckBox("只转入当前文件")
        layout.addWidget(self.current_only)
        self.status = QLabel()
        self.status.setWordWrap(True)
        self.status.setTextFormat(Qt.TextFormat.PlainText)
        layout.addWidget(self.status)

        buttons = QHBoxLayout()
        folder = QPushButton("扩展目录")
        folder.clicked.connect(self._open_extension_directory)
        buttons.addWidget(folder)
        buttons.addStretch()
        self.send = QPushButton("转入 ChatGPT")
        self.send.setObjectName("AnalyzeButton")
        self.send.clicked.connect(self._start)
        buttons.addWidget(self.send)
        close = QPushButton("关闭")
        close.clicked.connect(self.reject)
        buttons.addWidget(close)
        layout.addLayout(buttons)
        self.question.textChanged.connect(self._update_button)

    def show_for(self, request, current, scope):
        self._request, self._current = request, current
        self.scope.setText(f"{len(request['paths'])} 个已解压文本日志 · {scope}")
        self.current_only.setEnabled(current in request["paths"])
        if not self.current_only.isEnabled():
            self.current_only.setChecked(False)
        if not self._timer.isActive():
            self.status.setText(
                "附件将在 ChatGPT 网页中上传。首次使用请在默认 Edge 或 Chrome 加载扩展目录。"
            )
        self._update_button()
        self.show()
        self.raise_()
        self.question.setFocus()

    def _update_button(self):
        running = self.worker is not None and self.worker.isRunning()
        self.send.setEnabled(
            bool(self._request and self.question.text().strip() and not running)
        )

    def _open_extension_directory(self):
        folder = extension_directory()
        if (folder / "manifest.json").is_file():
            QDesktopServices.openUrl(QUrl.fromLocalFile(str(folder)))
            self.status.setText(
                "在默认浏览器打开 edge://extensions 或 chrome://extensions，开启开发人员模式后加载此目录。"
            )
        else:
            self.status.setText(
                "当前目录缺少浏览器扩展。请重新解压完整的 Windows 下载包。"
            )

    def _start(self):
        if not self.send.isEnabled():
            return
        self._timer.stop()
        self._bridge.clear()
        self._generation += 1
        generation = self._generation
        paths = (
            [self._current] if self.current_only.isChecked() else self._request["paths"]
        )
        request = {
            **self._request,
            "operation": "web_handoff",
            "paths": paths,
            "question": self.question.text().strip(),
        }
        self.worker = AnalysisProcess(self._session, request)
        self.worker.progress.connect(lambda _, text: self._progress(generation, text))
        self.worker.finished.connect(lambda data: self._prepared(generation, data))
        self.status.setText("正在后台准备 TXT 附件…")
        self.send.setEnabled(False)
        self.worker.start()

    def _progress(self, generation, text):
        if generation == self._generation:
            self.status.setText(text)

    def _prepared(self, generation, data):
        QTimer.singleShot(20, self._update_button)
        if generation != self._generation:
            return
        if data.get("error") or data.get("cancelled"):
            self.status.setText(data.get("error") or "已取消准备附件。")
            return
        try:
            target = self._bridge.stage(data)
        except OSError:
            self.status.setText("无法开启本机转入通道。请重试。")
            return
        if not QDesktopServices.openUrl(QUrl(target)):
            self._bridge.clear()
            self.status.setText(
                "打不开默认浏览器。请将已安装扩展的 Edge 或 Chrome 设为默认浏览器。"
            )
            return
        self._opened_at = monotonic()
        self._sent_scope = data["scope"]
        self.status.setText(f"已打开 ChatGPT 网页 · {self._sent_scope}")
        self._timer.start()

    def _poll(self):
        status = self._bridge.status()
        if status == "reading":
            self.status.setText("浏览器已接收，正在填写草稿和附件…")
        elif status == "waiting" and monotonic() - self._opened_at >= 5:
            self.status.setText(
                "正在等待网页。首次使用请确认默认浏览器已加载扩展，并已登录 ChatGPT。"
            )
        elif status == "ready":
            self.status.setText(
                "问题和附件已放入网页草稿。待附件上传完成后，在网页点发送。"
            )
            self._timer.stop()
        elif status == "incomplete":
            self.status.setText("网页未确认附件和问题都已加入。请查看网页提示。")
            self._timer.stop()
        elif status == "expired":
            self.status.setText("本次转入已超时。确认浏览器扩展和登录状态后重新转入。")
            self._timer.stop()

    def _dismissed(self):
        self._generation += 1
        if self.worker is not None and self.worker.isRunning():
            self.worker.requestInterruption()

    def reset_input(self):
        self.reject()
        self._dismissed()
        self._timer.stop()
        self._bridge.clear()
        self._request = self._current = None

    def shutdown(self):
        self.reset_input()
        self._session.stop()
        self._bridge.close()
