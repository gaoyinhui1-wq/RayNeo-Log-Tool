"""Local illustration of cited source events, never invents or aligns clocks."""
from collections import defaultdict
from pathlib import Path
from PyQt6.QtCore import Qt,QRect
from PyQt6.QtGui import QPixmap,QPainter,QColor,QFont
from PyQt6.QtWidgets import QDialog,QVBoxLayout,QScrollArea,QLabel,QPushButton,QHBoxLayout,QFileDialog,QApplication

def show_timeline(parent, incidents):
    groups=defaultdict(list)
    for row in incidents:
        groups[row['full_path']].append(row)
    total=len(incidents)
    width=1080; height=112+sum(44+56*len(rows) for rows in groups.values())
    # Bound the image size and say how many evidence events were included.
    if total>120:
        left=120; limited={}
        for path,rows in groups.items():
            if left<=0: break
            limited[path]=rows[:left]; left-=len(limited[path])
        groups=limited; height=112+sum(44+56*len(rows) for rows in groups.values())
    image=QPixmap(width,height); image.fill(QColor('#ffffff'))
    p=QPainter(image); p.setRenderHint(QPainter.RenderHint.Antialiasing)
    p.setPen(QColor('#172334')); p.setFont(QFont('Microsoft YaHei',18,QFont.Weight.Bold)); p.drawText(24,35,'AI 引用证据时间线')
    p.setFont(QFont('Microsoft YaHei',10)); p.setPen(QColor('#51647a')); p.drawText(24,63,f'共 {total} 条引用，图中 {sum(map(len,groups.values()))} 条；按文件原始行号排列，不跨端对时、不表示因果。')
    y=88
    for path,rows in groups.items():
        p.fillRect(20,y,1040,34,QColor('#edf2f8')); p.setPen(QColor('#172334')); p.setFont(QFont('Microsoft YaHei',11,QFont.Weight.Bold)); p.drawText(QRect(32,y,1010,34),Qt.AlignmentFlag.AlignVCenter,p.fontMetrics().elidedText(str(path),Qt.TextElideMode.ElideMiddle,1010)); y+=44
        for row in sorted(rows,key=lambda r:r['line']):
            p.setPen(QColor('#9aafc5')); p.drawLine(34,y,34,y+56); p.setBrush(QColor('#315d91')); p.drawEllipse(29,y+12,10,10)
            p.setPen(QColor('#172334')); p.setFont(QFont('Microsoft YaHei',10,QFont.Weight.Bold)); timestamp=row.get('time'); p.drawText(52,y+20,f'第 {row["line"]+1} 行   {timestamp if timestamp else "无可解析时间"}')
            p.setFont(QFont('Microsoft YaHei',10)); p.setPen(QColor('#51647a')); p.drawText(QRect(52,y+24,990,28),Qt.AlignmentFlag.AlignVCenter,p.fontMetrics().elidedText('AI 说明：'+str(row.get('custom_analysis','')).replace('\n',' '),Qt.TextElideMode.ElideRight,985)); y+=56
    p.end()
    dialog=QDialog(parent); dialog.setWindowTitle('证据时间线（可复制或保存 PNG）'); dialog.resize(800,560)
    layout=QVBoxLayout(dialog); scroll=QScrollArea(); label=QLabel(); label.setPixmap(image); scroll.setWidget(label); layout.addWidget(scroll)
    bar=QHBoxLayout(); copy=QPushButton('复制图片'); save=QPushButton('保存 PNG'); bar.addWidget(copy); bar.addWidget(save); layout.addLayout(bar)
    copy.clicked.connect(lambda: QApplication.clipboard().setPixmap(image))
    def export():
        name,_=QFileDialog.getSaveFileName(dialog,'保存证据时间线','RayNeo-证据时间线.png','PNG (*.png)')
        if name: image.save(name,'PNG')
    save.clicked.connect(export); dialog.exec()
