from PyQt6.QtWidgets import QDialog,QFormLayout,QLineEdit,QLabel,QCheckBox,QDialogButtonBox,QMessageBox,QPushButton,QVBoxLayout
from .ai_providers import PROVIDERS,DOMESTIC,APIClient
import webbrowser

class ProviderDialog(QDialog):
    def __init__(self,parent,name,store):
        super().__init__(parent)
        self.name,self.store=name,store
        self.setWindowTitle(name+' 接口设置')
        self.resize(480,250)
        layout=QVBoxLayout(self); form=QFormLayout(); layout.addLayout(form)
        c=store.get(name)
        self.base=QLineEdit(c['base']); form.addRow('Base URL',self.base)
        self.model=QLineEdit(c['model']); self.model.setPlaceholderText('填写控制台中已开通的模型 ID / 接入点 ID'); form.addRow('模型 ID',self.model)
        self.key=QLineEdit(c['key']); self.key.setEchoMode(QLineEdit.EchoMode.Password); form.addRow('API Key',self.key)
        self.direct=QCheckBox('直连（不使用系统 HTTP 代理）'); self.direct.setChecked(c['direct']); form.addRow('',self.direct)
        hint=QLabel('官方 API 与网页会员额度不通用，可能收费。请先在厂商控制台设置预算。国内厂商通常可直接联网，仍以实际网络为准。Key 在 Windows 使用当前用户 DPAPI 加密保存。'); hint.setWordWrap(True); layout.addWidget(hint)
        link=QPushButton('打开厂商控制台'); link.clicked.connect(lambda: webbrowser.open(PROVIDERS[name][3])); layout.addWidget(link)
        if name == "豆包":
            free=QPushButton("查看官方安心体验模式（免费推理额度）")
            free.clicked.connect(lambda: webbrowser.open("https://docs.volcengine.com/docs/ark/free-inference-quota?lang=zh"))
            layout.addWidget(free)
        btn=QDialogButtonBox(QDialogButtonBox.StandardButton.Ok|QDialogButtonBox.StandardButton.Cancel); layout.addWidget(btn); btn.accepted.connect(self.save); btn.rejected.connect(self.reject)
    def save(self):
        c=dict(base=self.base.text().strip(),model=self.model.text().strip(),key=self.key.text().strip(),direct=self.direct.isChecked())
        try:
            APIClient(self.name,c); self.store.put(self.name,c)
        except Exception as exc:
            QMessageBox.warning(self,'配置失败',str(exc)); return
        self.accept()
