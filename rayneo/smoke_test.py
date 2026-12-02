"""Noninteractive check of the real application, used for packaged Windows builds."""

import argparse
import json
import os
from pathlib import Path
import tempfile
import sys
import time
import traceback
from unittest.mock import patch


def run_checks():
    # Import optional codecs explicitly so the frozen build proves their DLLs
    # are usable, rather than only proving that the Qt main window can open.
    import lz4.frame
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from PyQt6.QtCore import QSettings
    from PyQt6.QtWidgets import QApplication
    from . import __version__
    from .window import AppWindow

    payload = b"RayNeo packaged codec check"
    assert lz4.frame.decompress(lz4.frame.compress(payload)) == payload
    cipher = AESGCM(AESGCM.generate_key(bit_length=128))
    nonce = os.urandom(12)
    assert (
        cipher.decrypt(nonce, cipher.encrypt(nonce, payload, b"smoke"), b"smoke")
        == payload
    )
    app = QApplication.instance() or QApplication([])
    app.setStyle("Fusion")
    settings_dir = tempfile.TemporaryDirectory(prefix="rayneo_smoke_settings_")
    window = AppWindow(
        QSettings(
            str(Path(settings_dir.name) / "settings.ini"), QSettings.Format.IniFormat
        )
    )
    errors = []
    checks = ["LZ4 roundtrip", "AES-GCM roundtrip", "main window imports"]

    def wait_for(condition):
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            app.processEvents()
            if errors:
                raise RuntimeError("; ".join(errors))
            if condition():
                return
            time.sleep(0.005)
        raise RuntimeError(
            f"Application smoke test timed out ({window.lbl_status.text()}; "
            f"{window.statusBar().currentMessage()})"
        )

    def dialog_error(_parent, title, message, *_args, **_kwargs):
        errors.append(f"{title}: {message}")

    try:
        with tempfile.TemporaryDirectory(prefix="rayneo_smoke_") as temp:
            source = Path(temp) / "packaged_demo.log"
            source.write_text(
                "2026-01-01 09:59:59 [PackageInfo] versionName=1.2.3 versionCode=526, "
                "sdkVersion=4.5.6, Build.MODEL=Pixel 9 Pro, androidVersion=15\n"
                "2026-01-01 10:00:00 [System] Bluetooth stack crashed\n"
                "2026-01-01 10:00:00.500 ANCS subscribe failed\n"
                "2026-01-01 10:00:01 [INFO] disconnect then "
                + "x"
                * 3000
                + " DISCONNECT\n"
                "2026-01-01 10:01:00.100 auto reconnect trigger deviceId=test\n"
                "2026-01-01 10:01:01.250 BLE physical connect success deviceId=test\n"
                "2026-01-01 10:01:02.500 BLE RSSI=-51 deviceId=test\n"
                "2026-01-01 10:01:03 [ChannelRate] device=test ch=BLE dir=RX current=0.01 KB/s avg=0.02 KB/s\n"
                '2026-01-01 10:01:04 ANCS GlassesNotification displayed notificationId=12 message="通知已显示"\n'
                "2026-01-01 10:01:05 [Inference] modelName=QWEN3_7_MAX deviceModel=QWEN3_7_MAX\n",
                encoding="utf-8",
            )
            # Error dialogs must not block an unattended CI runner.
            with patch("rayneo.window.QMessageBox.warning", side_effect=dialog_error):
                window.show()
                assert not window.windowIcon().isNull()
                assert window.search_dock.isVisible()
                checks.append("application icon and permanent search")
                window.start_preview([str(source)], True)
                wait_for(lambda: not window._busy() and window.file_read_worker is None)
                assert "Bluetooth stack crashed" in window.viewer._log
                assert window.device_info.get("App版本") == "1.2.3+526"
                assert window.device_info.get("RayneoNet SDK") == "v4.5.6"
                assert window.device_info.get("手机型号") == "Pixel 9 Pro"
                checks.append("file import, preview and device versions")

                # Exercise the actual AI job and renderer without using a real account/allowance.
                class MockGPT:
                    current = {"access_token": "test"}

                    def infer(self, model, instructions, text, cancelled):
                        if "本轮只制定检索计划" in instructions:
                            return json.dumps({"terms": ["ANCS", "reconnect", "RSSI"]})
                        return json.dumps(
                            {
                                "analysis": "ANCS 订阅失败",
                                "metrics": "样本有限",
                                "conclusion": "需要进一步排查",
                                "limitations": "模拟",
                                "evidence": [
                                    {"id": "F1:L3", "reason": "ANCS 失败记录"}
                                ],
                            }
                        )

                request = dict(
                    provider="豆包",
                    paths=[str(source)],
                    model="fixture",
                    question="ANCS 回连",
                    scope=dict(
                        mode="全部日志", points=[], start=None, end=None, minutes=10
                    ),
                )
                window.lbl_status.setToolTip("GPT 套餐授权额度已用完")
                window.statusBar().showMessage("GPT 套餐授权额度已用完")
                window.combo_provider.setCurrentText("豆包")
                assert all(not action.isVisible() for action in window._plan_actions)
                assert not window.lbl_status.toolTip()
                assert not window.statusBar().currentMessage()
                assert [
                    window.combo_access.itemText(i)
                    for i in range(window.combo_access.count())
                ] == ["账号登录", "API 接口"]
                checks.append("provider-specific controls")
                if (
                    getattr(sys, "frozen", False)
                    or os.environ.get("RAYNEO_TEST_BROWSER") == "1"
                ):
                    start_job = window._start_gpt_job
                    with patch.object(
                        window,
                        "_start_gpt_job",
                        side_effect=lambda operation, **data: start_job(
                            operation, offline_fixture=True, **data
                        ),
                    ):
                        window.btn_rules.click()
                    wait_for(lambda: not window._busy())
                    assert "关闭浏览器窗口后，可开始分析" in window.lbl_status.text()
                    checks.append(
                        "account button uses a normal browser and reuses the saved session"
                    )
                    # Cancel while the live Chromium process is waiting on a reply,
                    # then run both rounds on the same UI without reinstalling anything.
                    window._start_gpt_job("browser_self_test", stall=True, **request)
                    wait_for(lambda: "等待第 1/2 轮" in window.lbl_status.text())
                    window.search_input.setText("subscribe")
                    window.btn_next.click()
                    wait_for(lambda: window.viewer.selected_text() == "subscribe")
                    assert window._analysis_pending and window.btn_cancel.isEnabled()
                    checks.append("find next while waiting for an AI reply")
                    started = time.monotonic()
                    window.cancel_tasks()
                    wait_for(lambda: not window._busy())
                    assert time.monotonic() - started < 3
                    assert window.btn_analyze.isEnabled()
                    assert "取消" in window.lbl_status.text()
                    checks.append("cancel blocked browser and start again")
                    window._start_gpt_job("browser_self_test", **request)
                    wait_for(lambda: not window._busy())
                    checks.append(
                        "two-round Chromium analysis recovers from a real textarea limit"
                    )
                else:
                    from .gpt_job import _analyze

                    window.analysis_done(_analyze(MockGPT(), request, lambda *_: None))
                    checks.append("AI report (mock)")
                assert window.has_analyzed and window.incidents, (
                    window.statusBar().currentMessage()
                )
                assert window.incidents[0]["line"] == 2
                assert "ANCS 订阅失败" in window.txt_analysis.toPlainText()
                assert "ANCS subscribe failed" in window.txt_analysis.toPlainText()
                checks.append("AI analysis and verified source evidence")
                window.search_input.setText("disconnect")
                window.filter_all()
                wait_for(
                    lambda: (
                        window.match_model.search_spec is not None
                        and window.btn_filter.isEnabled()
                        and not window.search_worker.isRunning()
                    )
                )
                assert len(window.match_model.rows) == 1
                assert len(window.match_model.row_spans(0)) == 2
                window.font_size.setCurrentText("16")
                assert window.tbl_matches.font().pointSize() == 16
                assert window.viewer.font().pointSize() == 16
                window.viewer.zoom_code_font(-120)
                assert window.font_size.currentText() == "15"
                assert window.tbl_matches.font().pointSize() == 15
                checks.append("log and filter result font sizes stay synchronized")
                bar = window.match_scroll
                assert bar.maximum() > 1024
                bar.setValue(bar.maximum())
                visible = window.match_model.row_text(0, bar.value(), 4096)
                assert visible and visible[-1] == "T"
                assert not window.tbl_matches.grab().isNull()
                checks.append("horizontal scrolling to the end of a long filter result")
                window.match_clicked(window.match_model.index(0, 2))
                window.viewer.copy()
                assert app.clipboard().text() == "disconnect"
                window.incident_clicked(window.tbl_incidents.model().index(0, 0))
                wait_for(lambda: window.viewer.current_line_col()[0] == 3)
                checks.append("AI evidence source navigation")
                assert not window.grab().isNull()
                checks.extend(
                    ["filter hit metadata", "navigation and clipboard", "Qt rendering"]
                )
    finally:
        # Close only the work started by this check, never terminate a thread.
        for worker in (
            window.worker,
            window.preview_worker,
            window.version_worker,
            window.file_read_worker,
            window.search_worker,
            window.find_worker,
            window.decrypt_worker,
        ):
            if worker is not None and worker.isRunning():
                worker.requestInterruption()
                worker.wait(5000)
        window.close()
        app.processEvents()
        settings_dir.cleanup()
    return {"status": "passed", "version": __version__, "checks": checks}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--smoke-test", action="store_true")
    parser.add_argument("--smoke-test-output", required=True)
    args = parser.parse_args()
    report = Path(args.smoke_test_output).resolve()
    try:
        result = run_checks()
        status = 0
    except Exception as exc:
        result = {
            "status": "failed",
            "error": str(exc),
            "traceback": traceback.format_exc(),
        }
        status = 1
    report.parent.mkdir(parents=True, exist_ok=True)
    report.write_text(
        json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    return status
