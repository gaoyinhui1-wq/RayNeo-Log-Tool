import json
import unittest
import zipfile
from datetime import datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

from gui_support import GuiCase
from rayneo.web_handoff import HandoffBridge, prepare_web_bundle


def local_url(web_url):
    parts = urlsplit(web_url)
    port, token = parts.fragment.removeprefix("rayneo=").split(".")
    return f"http://127.0.0.1:{int(port)}/handoff/{token}"


class WebHandoffTests(GuiCase):
    def test_one_click_from_unpacked_logs_opens_draft_with_original_and_question(self):
        archive = self.root / "device.zip"
        with zipfile.ZipFile(archive, "w") as zipped:
            zipped.writestr(
                "native_ios.log", "2026-11-24 14:20:02 OTA firmware checksum failed\n"
            )
        self.win.start_preview([str(archive)], True)
        self.wait(lambda: not self.win._busy() and self.win.file_read_worker is None)
        self.assertTrue(self.win.btn_web_handoff.isVisible())
        self.win.btn_web_handoff.click()
        dialog = self.win.web_handoff
        self.assertFalse(dialog.send.isEnabled())
        dialog.question.setText("14:20 升级卡在哪一步？")
        with patch(
            "rayneo.web_handoff_dialog.QDesktopServices.openUrl", return_value=True
        ) as open_url:
            dialog.send.click()
            self.wait(lambda: open_url.call_count == 1)
        uri = open_url.call_args.args[0].toString()
        self.assertEqual(urlsplit(uri).hostname, "chatgpt.com")
        self.assertNotIn("OTA", uri)
        self.assertNotIn("native_ios.log", uri)
        address = local_url(uri)
        with urlopen(address, timeout=2) as response:
            data = json.load(response)
            self.assertEqual(response.headers["Cache-Control"], "no-store")
        self.assertIn("升级卡在哪一步", data["question"])
        self.assertIn("native_ios.log", data["attachment"])
        self.assertIn("OTA firmware checksum failed", data["attachment"])
        self.assertEqual(data["filename"], "RayNeo-解压日志.txt")
        with self.assertRaises(HTTPError) as replay:
            urlopen(address, timeout=2)
        self.assertEqual(replay.exception.code, 404)
        replay.exception.close()
        with urlopen(Request(address + "/ready", method="POST"), timeout=2) as ack:
            self.assertEqual(ack.status, 204)
        self.wait(lambda: "已放入网页草稿" in dialog.status.text())


class WebBundleTests(unittest.TestCase):
    def test_limits_and_scope_are_explicit_in_the_attachment(self):
        with TemporaryDirectory() as folder:
            path = Path(folder) / "firmware.log"
            path.write_text(
                "2026-11-24 14:00:00 healthy heartbeat\n" * 42000
                + "2026-11-24 14:20:02 OTA firmware checksum failed\n",
                encoding="utf-8",
            )
            data = prepare_web_bundle(
                [str(path)], (), {}, "14:20 升级失败", lambda *_: None
            )
            self.assertIn("已按问题", data["scope"])
            self.assertIn("firmware.log:42001", data["attachment"])
            windows = (
                (datetime(2026, 11, 24, 14, 20), datetime(2026, 11, 24, 14, 21)),
            )
            data = prepare_web_bundle(
                [str(path)], windows, {}, "14:20 升级失败", lambda *_: None
            )
            self.assertIn("[42001] 2026-11-24 14:20:02", data["attachment"])
            self.assertNotIn("heartbeat", data["attachment"])

    def test_expired_transfer_cannot_read_attachment(self):
        bridge = HandoffBridge()
        self.addCleanup(bridge.close)
        with patch("rayneo.web_handoff.LINK_LIFETIME", 0):
            address = local_url(bridge.stage({"attachment": "original"}))
        with self.assertRaises(HTTPError) as expired:
            urlopen(address, timeout=2)
        self.assertEqual(expired.exception.code, 404)
        expired.exception.close()
        self.assertEqual(bridge.status(), "expired")
