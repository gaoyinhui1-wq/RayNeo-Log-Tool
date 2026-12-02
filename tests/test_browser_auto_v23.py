import json
import os
import shutil
import subprocess
import sys
import time
import unittest
from tempfile import TemporaryDirectory
from unittest.mock import patch
from pathlib import Path
from types import SimpleNamespace
from rayneo.browser_auto import (
    BrowserAutoClient,
    allowed_url,
    extract_reply,
    profile_path,
)
from rayneo.browser_runtime import load_browser_automation
from rayneo.gpt_job import AIProcess


class BrowserAutoTests(unittest.TestCase):
    def test_source_install_diagnosis_preserves_missing_module_name(self):
        with patch.dict(sys.modules, {"playwright.sync_api": None}):
            with self.assertRaisesRegex(
                RuntimeError, "源码版.*[\s\S]*playwright.sync_api"
            ):
                load_browser_automation()

    def test_incomplete_extraction_names_the_missing_file(self):
        with (
            TemporaryDirectory() as folder,
            patch.object(sys, "frozen", True, create=True),
            patch.object(sys, "_MEIPASS", folder, create=True),
        ):
            with self.assertRaisesRegex(
                RuntimeError, "便携版.*browser_runtime/playwright/sync_api/__init__.py"
            ):
                load_browser_automation()

    def test_origin(self):
        self.assertTrue(allowed_url("豆包", "https://www.doubao.com/chat/"))
        for url in (
            "http://www.doubao.com/",
            "https://doubao.com.evil.test/",
            "https://evil.test/?doubao.com",
            "https://www.doubao.com@evil.test/",
        ):
            self.assertFalse(allowed_url("豆包", url))

    def test_distinct_profiles(self):
        self.assertNotEqual(profile_path("豆包"), profile_path("DeepSeek"))

    def test_marker_and_schema(self):
        marker = "test"
        prompt = "RAYNEO_BEGIN_test，然后写 JSON，最后 RAYNEO_END_test。"
        reply = 'RAYNEO_BEGIN_test\n```json\n{"terms":["auth"]}\n```\nRAYNEO_END_test'
        self.assertIsNone(extract_reply(prompt, marker, 1))
        self.assertIsNone(extract_reply(reply, "other", 1))
        self.assertIsNone(extract_reply(reply, marker, 2))
        self.assertIsNone(extract_reply(reply[:-8], marker, 1))
        self.assertEqual(
            json.loads(extract_reply(prompt + "\n" + reply, marker, 1)),
            {"terms": ["auth"]},
        )

    def test_cancel_before_browser_start(self):
        client = BrowserAutoClient("豆包")
        with patch.object(client, "open") as launch:
            with self.assertRaises(InterruptedError):
                client.infer("web", "x", "x", lambda: True)
            launch.assert_not_called()

    def test_auth_redirect_requests_normal_login_before_sending(self):
        client = BrowserAutoClient("GPT")
        client.page = SimpleNamespace(
            url="https://accounts.google.com/v3/signin/rejected",
            is_closed=lambda: False,
        )
        with self.assertRaisesRegex(RuntimeError, "登录GPT"):
            client.composer(lambda: False)

    def test_native_browser_crash_keeps_windows_exit_code(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            code = -1073741819
            crashed = SimpleNamespace(poll=lambda: code, returncode=code)
            with (
                patch("rayneo.browser_auto.profile_path", return_value=root),
                patch(
                    "rayneo.browser_auto.installed_browser",
                    return_value=root / "msedge.exe",
                ),
                patch("rayneo.browser_auto.start_login_browser", return_value=crashed),
            ):
                with self.assertRaisesRegex(RuntimeError, r"Edge.*0xC0000005"):
                    BrowserAutoClient("GPT").login(lambda: False)
            self.assertFalse((root / "browser.txt").exists())

    def test_login_browser_survives_worker_cleanup_after_launcher_handoff(self):
        # Use real subprocesses and the normal JobSession teardown. The browser
        # stand-in reports back only after the worker has been disposed.
        browser = """
from pathlib import Path
import sys
import time
root = Path(sys.argv[1])
for _ in range(200):
    if (root / 'worker-cleaned').is_file():
        (root / 'browser-alive').touch()
        break
    time.sleep(0.025)
"""
        worker = """
from pathlib import Path
import subprocess
import sys
import time
directory, root, browser = sys.argv[1:]
request = Path(directory, 'request.jsonl')
for _ in range(200):
    if request.stat().st_size:
        break
    time.sleep(0.025)
else:
    raise RuntimeError('Test worker never received a request')
subprocess.Popen([sys.executable, '-c', browser, root])
Path(directory, 'response.jsonl').write_text(
    '{"kind":"result","data":{"web_login_launched":true}}\\n', encoding='utf-8'
)
time.sleep(5)
"""
        spawn = subprocess.Popen
        with TemporaryDirectory() as folder:
            root = Path(folder)
            session = AIProcess("browser_login", provider="GPT").session

            def launch_fixture(command, **options):
                directory = command[command.index("--job-service") + 1]
                return spawn(
                    [sys.executable, "-c", worker, directory, str(root), browser],
                    **options,
                )

            with patch("rayneo.job_process.subprocess.Popen", launch_fixture):
                try:
                    self.assertEqual(
                        session.execute({"task": "browser_login"}),
                        {"web_login_launched": True},
                    )
                    process = session.process
                finally:
                    session.stop()
            process.wait(timeout=5)
            (root / "worker-cleaned").touch()
            deadline = time.monotonic() + 4
            while (
                not (root / "browser-alive").is_file() and time.monotonic() < deadline
            ):
                time.sleep(0.025)
            self.assertTrue((root / "browser-alive").is_file())

    @unittest.skipUnless(
        os.environ.get("RAYNEO_TEST_BROWSER") == "1",
        "optional offline Chromium DOM test",
    )
    def test_two_round_dom(self):
        from playwright.sync_api import sync_playwright
        from rayneo.gpt_analysis import analyze
        import tempfile

        html = """<!doctype html><textarea id="prompt"></textarea><button aria-label="发送">Send</button><main></main><script>
        document.querySelector('button').onclick=()=>{
        let t=document.querySelector('textarea');let m=t.value.match(/RAYNEO_BEGIN_([a-f0-9]+)/)[1];
        let plan=t.value.includes('本轮只制定检索计划');let obj=plan?{terms:['auth']}:{analysis:'鉴权失败',conclusion:'鉴权失败',evidence:[{id:'F1:L2',reason:'失败'}],developer_feedback:'检查鉴权失败'};
        let d=document.createElement('div');let p=document.createElement('p');p.textContent='RAYNEO_BEGIN_'+m;let pre=document.createElement('pre');pre.textContent=JSON.stringify(obj);let q=document.createElement('p');q.textContent='RAYNEO_END_'+m;d.append(p,pre,q);document.querySelector('main').append(d);t.value='';};</script>"""
        with sync_playwright() as p, tempfile.TemporaryDirectory() as d:
            browser = p.chromium.launch(
                executable_path=(
                    p.chromium.executable_path
                    if Path(p.chromium.executable_path).is_file()
                    else shutil.which("chromium")
                ),
                headless=True,
                args=["--no-sandbox"],
            )
            page = browser.new_page()
            page.set_content(html)
            client = BrowserAutoClient("豆包")
            client.context = page.context
            client.page = page
            log = Path(d) / "demo.log"
            log.write_text(
                "2026-12-01 12:00:00 start\n2026-12-01 12:00:01 auth failed\n",
                encoding="utf-8",
            )
            with patch("rayneo.browser_auto.allowed_url", return_value=True):
                out = analyze(
                    client,
                    "web",
                    [str(log)],
                    "鉴权",
                    dict(mode="全部日志", points=[], minutes=10, start=None, end=None),
                )
            self.assertIn("auth failed", out["source_text"])
            self.assertEqual(page.locator("main > div").count(), 2)
            browser.close()


if __name__ == "__main__":
    unittest.main()
