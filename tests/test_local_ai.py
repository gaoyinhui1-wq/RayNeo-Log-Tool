import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch

from PyQt6.QtCore import QUrl

from gui_support import GuiCase
from rayneo.local_ai_service import MODEL, LocalAiError, Ollama, parse_findings


class LocalAiTests(GuiCase):
    def test_one_time_setup_then_automatic_review_of_imported_logs(self):
        calls = []
        installed = False

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_POST(self):
                nonlocal installed
                request = json.loads(
                    self.rfile.read(int(self.headers["Content-Length"]))
                )
                calls.append((self.path, request))
                status = 200
                if self.path == "/api/show":
                    data = {"model_info": {"general.architecture": "qwen3"}}
                    if not installed:
                        status, data = 404, {"error": "missing model"}
                    body = json.dumps(data).encode()
                elif self.path == "/api/pull":
                    installed = True
                    body = b'{"status":"pulling","total":50,"completed":20}\n{"status":"success"}\n'
                else:
                    evidence = json.loads(request["messages"][1]["content"])["证据"]
                    failure = next(
                        item for item in evidence if "checksum failed" in item["log"]
                    )
                    result = {
                        "findings": [
                            {
                                "assessment": "有直接证据",
                                "summary": "固件校验失败。",
                                "evidence_ids": [failure["id"]],
                            }
                        ],
                        "missing_evidence": "",
                    }
                    body = json.dumps(
                        {"done": True, "message": {"content": json.dumps(result)}}
                    ).encode()
                self.send_response(status)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                with patch("rayneo.local_ai_panel.OLLAMA_PORT", server.server_port):
                    panel = self.win.local_ai
                    self.assertFalse(panel.enabled)
                    self.win.open_local_ai_settings()
                    panel.setup_question.setText("14:20 固件升级失败")
                    panel.setup_enable.click()
                    self.wait(lambda: panel.enabled and not panel._setup.isVisible())
                    self.assertEqual(
                        [path for path, _ in calls],
                        ["/api/show", "/api/pull", "/api/show"],
                    )
                    self.assertTrue(
                        self.win.settings.value("local_ai/enabled", False, type=bool)
                    )

                    for index in range(2):
                        file = self.root / f"ota_{index}.log"
                        file.write_text(
                            "2026-11-24 14:20:00 OTA upgrade 60%\n"
                            "2026-11-24 14:20:02 OTA firmware checksum failed\n",
                            encoding="utf-8",
                        )
                        self.win.chk_auto_analyze.setChecked(index == 1)
                        self.win.start_preview([str(file)], True)
                        self.wait(
                            lambda: (
                                len([path for path, _ in calls if path == "/api/chat"])
                                == index + 1
                                and "固件校验失败" in panel.review.toPlainText()
                                and self.win.file_read_worker is None
                                and not self.win._busy()
                            )
                        )
                        ref = next(iter(panel._locations))
                        panel.review.anchorClicked.emit(QUrl(f"evidence:{ref}"))
                        self.assertEqual(self.win.current_file, str(file))
                        self.assertEqual(self.win.viewer.current_line_col()[0], 2)

                    self.assertEqual(sum(path == "/api/pull" for path, _ in calls), 1)
                    for _, request in calls:
                        self.assertEqual(request["model"], MODEL)
                        if "messages" in request:
                            self.assertEqual(
                                json.loads(request["messages"][1]["content"])["问题"],
                                "14:20 固件升级失败",
                            )
            finally:
                server.shutdown()
                thread.join(timeout=3)

    def test_cloud_metadata_and_unknown_citations_are_rejected(self):
        data = {
            "model_info": {"general.architecture": "qwen3"},
            "remote_model": "remote:cloud",
        }
        from io import BytesIO

        with patch.object(
            Ollama, "request", return_value=BytesIO(json.dumps(data).encode())
        ):
            with self.assertRaisesRegex(LocalAiError, "无法确认为本地"):
                Ollama(11434).has_local_model()
        findings, missing = parse_findings(
            {
                "done": True,
                "message": {
                    "content": json.dumps(
                        {
                            "findings": [
                                {
                                    "assessment": "有直接证据",
                                    "summary": "没发生的故障",
                                    "evidence_ids": ["E99"],
                                }
                            ],
                            "missing_evidence": "",
                        }
                    )
                },
            },
            {"E01": ("demo.log", 0)},
        )
        self.assertEqual(findings, [])
        self.assertIn("引用未对应", missing)
