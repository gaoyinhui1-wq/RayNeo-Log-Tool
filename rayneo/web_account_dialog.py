from PyQt6.QtWidgets import (QApplication,QDialog,QVBoxLayout,QHBoxLayout,QLabel,QPlainTextEdit,QPushButton,QDialogButtonBox,QMessageBox)
import webbrowser
from .web_account import WEB_URLS
from .gpt_analysis import parse_obj

class WebAccountDialog(QDialog):
    def __init__(self,parent,provider,stage,prompt):
        super().__init__(parent)
        self.provider,self.prompt=provider,prompt
        self.setWindowTitle(f'{provider} 网页分析 · 第 {stage}/2 步')
        self.resize(720,520)
        layout=QVBoxLayout(self)
        help_text=QLabel('使用已登录的官方网页，选择账号可用模型。复制本轮材料，粘贴到网页并发送；完成后复制模型返回的完整 JSON 到下方。工具不会读取账号 Token、自动上传或自动付费。请确认材料可提交。')
        help_text.setWordWrap(True); layout.addWidget(help_text)
        self.preview=QPlainTextEdit(prompt); self.preview.setReadOnly(True); self.preview.setMaximumBlockCount(0)
        layout.addWidget(self.preview,1)
        row=QHBoxLayout(); layout.addLayout(row)
        copy=QPushButton('复制本轮材料'); copy.clicked.connect(self.copy_prompt); row.addWidget(copy)
        launch=QPushButton('打开官方网页 / 登录'); launch.clicked.connect(self.open_web); row.addWidget(launch)
        layout.addWidget(QLabel('粘贴完整 AI 回复（JSON）'))
        self.reply=QPlainTextEdit(); self.reply.setPlaceholderText('在这里粘贴模型返回的 JSON，不要粘贴账号凭据。'); layout.addWidget(self.reply,1)
        buttons=QDialogButtonBox(QDialogButtonBox.StandardButton.Ok|QDialogButtonBox.StandardButton.Cancel)
        buttons.button(QDialogButtonBox.StandardButton.Ok).setText('提交回复并继续')
        buttons.button(QDialogButtonBox.StandardButton.Cancel).setText('取消分析')
        buttons.accepted.connect(self.validate); buttons.rejected.connect(self.reject); layout.addWidget(buttons)
    def copy_prompt(self):
        QApplication.clipboard().setText(self.prompt)
    def open_web(self):
        if not webbrowser.open(WEB_URLS[self.provider]):
            QMessageBox.warning(self,'打开网页失败',WEB_URLS[self.provider])
    def validate(self):
        try: parse_obj(self.reply.toPlainText())
        except Exception:
            QMessageBox.warning(self,'回复格式','请复制模型完整 JSON 回复（可含 JSON 代码围栏），不要只复制其中一段。'); return
        self.accept()
