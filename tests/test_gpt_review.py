import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch

from PyQt6.QtCore import QUrl

from gui_support import GuiCase
from rayneo.openai_review import DEFAULT_MODEL, parse_review


def response(findings, missing=""):
    return {
        "status": "completed",
        "output": [
            {
                "type": "message",
                "content": [
                    {
                        "type": "output_text",
                        "text": json.dumps(
                            {"findings": findings, "missing_evidence": missing}
                        ),
                    }
                ],
            }
        ],
    }


class GptReviewTests(GuiCase):
    def test_question_drives_local_filter_and_api_result_has_real_source_link(self):
        file = self.root / "customer_name.log"
        file.write_text(
            "2026-05-01 14:20:00 firmware progress 60% deviceId=RAY_TEST_SN\n"
            "2026-05-01 14:20:01 vendor signature rejected\n"
            "2026-05-01 14:20:02 OTA firmware checksum failed for user=person@example.com\n"
            '2026-05-01 14:20:03 ANCSAdapter::onNotificationComplete, notification: {"notificationUID":"1462","content":"do not upload this body"}\n'
            + "2026-05-01 23:30:05 ChannelRate [ChannelRate] total=2 KB\n"
            * 130,
            encoding="utf-8",
        )
        self.win.start_preview([str(file)], True)
        self.wait(lambda: not self.win._busy() and self.win.file_read_worker is None)
        requests = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_POST(self):
                request = json.loads(
                    self.rfile.read(int(self.headers["Content-Length"]))
                )
                requests.append((self.path, self.headers.get("Authorization"), request))
                evidence = json.loads(request["input"])["证据"]
                fail = next(
                    item for item in evidence if "checksum failed" in item["log"]
                )
                body = json.dumps(
                    response(
                        [
                            {
                                "assessment": "有直接证据",
                                "summary": "固件校验失败。",
                                "evidence_ids": [fail["id"]],
                            }
                        ]
                    )
                ).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                with patch(
                    "rayneo.gpt_dialog.OPENAI_URL",
                    f"http://127.0.0.1:{server.server_port}/v1/responses",
                ):
                    self.win.open_gpt_analysis()
                    dlg = self.win._gpt_window
                    self.assertFalse(dlg.prepare.isEnabled())
                    self.assertFalse(dlg.send.isEnabled())
                    dlg.question.setText("14:20 眼镜升级卡在60%，是什么原因？")
                    dlg.prepare.click()
                    self.wait(lambda: dlg.send.isEnabled())
                    self.assertEqual(requests, [])
                    preview = dlg.preview.toPlainText()
                    for secret in (
                        "customer_name",
                        "RAY_TEST_SN",
                        "person@example.com",
                        "do not upload this body",
                    ):
                        self.assertNotIn(secret, preview)
                    self.assertIn("vendor signature rejected", preview)
                    self.assertIn("OTA firmware checksum failed", preview)
                    dlg.key.setText("mock-test-key")
                    dlg.send.click()
                    self.wait(lambda: dlg.tabs.currentWidget() is dlg.review)
                    self.assertIn("固件校验失败", dlg.review.toPlainText())
                    path, auth, request = requests.pop()
                    self.assertEqual(path, "/v1/responses")
                    self.assertEqual(auth, "Bearer mock-test-key")
                    self.assertEqual(request["model"], DEFAULT_MODEL)
                    self.assertEqual(request["input"], preview)
                    self.assertFalse(request["store"])
                    self.assertNotIn("mock-test-key", json.dumps(request))
                    ref = next(
                        item["id"]
                        for item in json.loads(preview)["证据"]
                        if "checksum failed" in item["log"]
                    )
                    dlg.review.anchorClicked.emit(QUrl(f"evidence:{ref}"))
                    self.assertEqual(self.win.viewer.current_line_col()[0], 3)
                    dlg.question.setText("重新分析音频问题")
                    self.assertFalse(dlg.send.isEnabled())
                    self.assertEqual(dlg.review.toPlainText(), "")
                    dlg.close()
                    self.wait(lambda: self.win._gpt_window is None)
            finally:
                server.shutdown()
                thread.join(timeout=3)

    def test_model_cannot_reference_a_line_outside_the_selected_evidence(self):
        result = response(
            [
                {
                    "assessment": "有直接证据",
                    "summary": "虚构根因",
                    "evidence_ids": ["E99"],
                }
            ]
        )
        findings, missing = parse_review(json.dumps(result), {"E01": ("test.log", 0)})
        self.assertEqual(findings, [])
        self.assertIn("未对应", missing)
