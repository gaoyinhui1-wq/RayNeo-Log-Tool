import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch
from rayneo.ingestion import scan_text_file, read_text_file, stable_text_encoding
from rayneo.gpt_analysis import LogCorpus, analyze
from rayneo.browser_auto import BrowserAutoClient, ComposerRejected

SCOPE = dict(mode="全部日志", points=[], minutes=10, start=None, end=None)


class EncodingTests(unittest.TestCase):
    def test_chinese_encodings_roundtrip(self):
        text = "2026-12-02 10:00:01 眼镜回连失败\n2026-12-02 10:00:02 通知已显示\n"
        with tempfile.TemporaryDirectory() as td:
            for codec in (
                "utf-8",
                "utf-8-sig",
                "gb18030",
                "utf-16",
                "utf-16-le",
                "utf-16-be",
                "utf-32",
            ):
                with self.subTest(codec=codec):
                    p = Path(td) / "中文目录日志.log"
                    p.write_bytes(text.encode(codec))
                    self.assertEqual(read_text_file(p), text)
                    self.assertEqual(
                        scan_text_file(p, lambda f: f.readlines()),
                        text.splitlines(True),
                    )

    def test_late_gbk_no_double_count(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "晚出现中文.log"
            lines = ["normal line\n"] * 2000 + ["鉴权失败\n"]
            p.write_bytes("".join(lines).encode("gb18030"))
            visits = []

            def scan(stream):
                visits.append(1)
                return list(stream)

            self.assertEqual(scan_text_file(p, scan), lines)
            self.assertEqual(visits, [1])
            corpus = LogCorpus([str(p)], SCOPE, lambda: False, lambda *_: None)
            corpus.sample()
            self.assertEqual(corpus.stats[1], (2001, 2001))
            text, _ = corpus.retrieve(["鉴权失败"])
            self.assertIn("F1:L2001 鉴权失败", text)

    def test_invalid_bom_does_not_silently_replace(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "broken.log"
            p.write_bytes(b"\xef\xbb\xbfabc\xff")
            with self.assertRaises(UnicodeError):
                stable_text_encoding(p)
            self.assertIsNone(read_text_file(p))

    def test_large_legacy_log_is_sampled_then_retrieved_without_duplicate_rows(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "眼镜.log"
            path.write_bytes(
                b"healthy heartbeat\n" * 45000 + "蓝牙鉴权失败\n".encode("gb18030")
            )
            corpus = LogCorpus([str(path)], SCOPE, lambda: False, lambda *_: None)
            manifest, sample = corpus.sample()
            self.assertIn("大小=", manifest)
            self.assertEqual(len(sample.splitlines()), 4)
            self.assertFalse(corpus.complete)
            found, summary = corpus.retrieve(["鉴权"])
            self.assertIn("F1:L45001 蓝牙鉴权失败", found)
            self.assertEqual(found.count("F1:L45001"), 1)
            self.assertIn('"鉴权": 1', summary)

    def test_large_log_planning_does_not_send_out_of_range_prefix(self):
        from datetime import datetime

        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "眼镜.log"
            path.write_text(
                "2026-12-01 12:00:00 OUTSIDE_RANGE\n" * 20000, encoding="utf-8"
            )
            scope = {
                **SCOPE,
                "mode": "按测试周期分析",
                "start": datetime(2026, 12, 2),
                "end": datetime(2026, 12, 3),
            }
            corpus = LogCorpus([str(path)], scope, lambda: False, lambda *_: None)
            self.assertEqual(corpus.sample()[1], "")
            self.assertEqual(corpus.retrieve(["OUTSIDE_RANGE"])[0], "")

    def test_cancel_propagates(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "log"
            p.write_text("正常\n", encoding="utf-8")
            corpus = LogCorpus([str(p)], SCOPE, lambda: True, lambda *_: None)
            with self.assertRaises(InterruptedError):
                corpus.sample()

    def test_web_budget_and_chinese_evidence(self):
        class Client:
            web_ui = True
            calls = []

            def infer(self, model, instructions, text, cancelled):
                self.calls.append(text)
                if len(self.calls) == 1:
                    return '{"terms":["鉴权"]}'
                return json.dumps(
                    dict(
                        analysis="鉴权异常",
                        conclusion="鉴权失败",
                        evidence=[dict(id="F1:L1", reason="失败")],
                    ),
                    ensure_ascii=False,
                )

        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "日志.log"
            p.write_text("鉴权失败\n", encoding="gb18030")
            c = Client()
            result = analyze(c, "web", [str(p)], "回连异常", SCOPE)
            self.assertIn("鉴权失败", result["source_text"])
            self.assertEqual(result["incidents"][0]["line"], 0)
            self.assertEqual(len(c.calls), 2)


@unittest.skipUnless(os.environ.get("RAYNEO_TEST_BROWSER") == "1", "Chromium required")
class BrowserFailureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from playwright.sync_api import sync_playwright

        cls.pw = sync_playwright().start()
        cls.browser = cls.pw.chromium.launch(
            executable_path=(
                cls.pw.chromium.executable_path
                if Path(cls.pw.chromium.executable_path).is_file()
                else shutil.which("chromium")
            ),
            headless=True,
            args=["--no-sandbox"],
        )

    @classmethod
    def tearDownClass(cls):
        cls.browser.close()
        cls.pw.stop()

    def setup_client(self, html, provider="豆包"):
        page = self.browser.new_page()
        self.addCleanup(page.close)
        page.set_content(html)
        c = BrowserAutoClient(provider)
        c.context = page.context
        c.page = page
        c.composer_timeout = 0.8
        c.submit_timeout = 0.8
        c.reply_timeout = 3
        return c, page

    def test_no_submit_detected(self):
        c, p = self.setup_client(
            '<textarea></textarea><button aria-label="发送" onclick="window.sent=(window.sent||0)+1">发送</button>'
        )
        with patch("rayneo.browser_auto.allowed_url", return_value=True):
            with self.assertRaisesRegex(RuntimeError, "发送未确认"):
                c.infer("web", "指令", "内容")
        self.assertEqual(p.evaluate("window.sent"), 1)

    def test_contenteditable_display_changes_keep_full_message(self):
        c, p = self.setup_client(
            '<div id="prompt-textarea" contenteditable="true"></div>'
            '<button aria-label="发送">发送</button><main></main>'
            """<script>
const editor = document.querySelector('#prompt-textarea');
document.querySelector('button').onclick = () => {
  window.sent = (window.sent || 0) + 1;
  const reply = document.createElement('article');
  reply.dataset.messageAuthorRole = 'assistant';
  reply.textContent = '{"terms":["ANCS"]}';
  document.querySelector('main').append(reply);
  editor.replaceChildren();
};
</script>"""
        )
        with patch("rayneo.browser_auto.allowed_url", return_value=True):
            reply = c.infer("web", "检索", "F1:L1 ANCS\t   失败\n\nF1:L2 眼镜🙂")
        self.assertEqual(json.loads(reply), {"terms": ["ANCS"]})
        self.assertEqual(p.evaluate("window.sent"), 1)

    def test_editor_rewrite_is_cleared_before_any_send(self):
        c, p = self.setup_client(
            '<textarea></textarea><button aria-label="发送" onclick="window.sent=1">发送</button>'
            """<script>
const editor = document.querySelector('textarea');
editor.addEventListener('input', () => {
    setTimeout(() => { editor.value = editor.value.replace('ANCS', 'ANXD'); }, 35);
});
</script>"""
        )
        with patch("rayneo.browser_auto.allowed_url", return_value=True):
            with self.assertRaises(ComposerRejected):
                c.infer("web", "指令", "F1:L1 ANCS")
        self.assertEqual(c.round, 0)
        self.assertIsNone(p.evaluate("window.sent"))
        self.assertEqual(p.locator("textarea").input_value(), "")

    def test_compact_retries_keep_scope_and_validate_only_submitted_evidence(self):
        for cap in ("native", "script"):
            with self.subTest(cap=cap), tempfile.TemporaryDirectory() as td:
                file = Path(td) / "蓝牙.log"
                rows = [
                    f"2026-12-02 10:00:{i % 60:02} ANCS 测试🙂 " + "字段内容" * 60
                    for i in range(80)
                ]
                file.write_text("\n".join(rows) + "\n", encoding="utf-8")
                attribute = 'maxlength="1650"' if cap == "native" else ""
                c, p = self.setup_client(
                    f"<textarea {attribute}></textarea>"
                    '<button aria-label="发送">发送</button><main></main>'
                    """<script>
const editor = document.querySelector('textarea');
window.prompts = [];
if (!editor.hasAttribute('maxlength')) {
    editor.addEventListener('input', () => {
        editor.value = editor.value.slice(0, 1650);
    });
}
document.querySelector('button').onclick = () => {
    const prompt = editor.value;
    window.prompts.push(prompt);
    editor.value = '';
    const reply = document.createElement('article');
    reply.dataset.messageAuthorRole = 'assistant';
    reply.textContent = JSON.stringify(window.prompts.length === 1
        ? { terms: ['ANCS'] }
        : { analysis: '异常', conclusion: '分析完成', evidence: [
            {id:'F1:L1', reason:'首条'}, {id:'F1:L80', reason:'末条'},
            {id:'F1:L42', reason:'未收到'}
        ]});
    document.querySelector('main').append(reply);
};
</script>"""
                )
                with patch("rayneo.browser_auto.allowed_url", return_value=True):
                    result = analyze(
                        c, "web", [str(file)], "ANCS 上镜为什么失败？", SCOPE
                    )
                prompts = p.evaluate("window.prompts")
                self.assertEqual(len(prompts), 2)
                self.assertEqual(c.round, 2)
                for prompt in prompts:
                    self.assertIn("用户问题：ANCS 上镜为什么失败？", prompt)
                    self.assertIn(str(SCOPE), prompt)
                    self.assertIn("RAYNEO_END_", prompt)
                self.assertIn("F1:L80", prompts[1])
                self.assertNotIn("F1:L42 ", prompts[1])
                self.assertEqual({row["line"] for row in result["incidents"]}, {0, 79})
                self.assertIn("网页输入框限长", result["report_text"])
                self.assertIn("已剔除 1 个无效引用", result["report_text"])

    def test_existing_draft_not_overwritten(self):
        c, p = self.setup_client(
            '<textarea>原来的草稿</textarea><button aria-label="发送">发送</button>'
        )
        with patch("rayneo.browser_auto.allowed_url", return_value=True):
            with self.assertRaisesRegex(RuntimeError, "已有草稿"):
                c.infer("web", "指令", "内容")
        self.assertEqual(p.locator("textarea").input_value(), "原来的草稿")

    def test_missing_input_detected(self):
        c, p = self.setup_client("<main>登录页面</main>")
        with patch("rayneo.browser_auto.allowed_url", return_value=True):
            with self.assertRaisesRegex(RuntimeError, "聊天输入框"):
                c.infer("web", "指令", "内容")

    def test_challenge_no_send(self):
        c, p = self.setup_client(
            '<textarea></textarea><div id="captcha_container">验证</div>'
        )
        with patch("rayneo.browser_auto.allowed_url", return_value=True):
            with self.assertRaisesRegex(RuntimeError, "需要验证"):
                c.infer("web", "指令", "内容")
        self.assertEqual(p.locator("textarea").input_value(), "")

    def test_no_reply_no_resend(self):
        c, p = self.setup_client(
            "<textarea></textarea><button aria-label=\"发送\" onclick=\"window.sent=(window.sent||0)+1;document.querySelector('textarea').value=''\">发送</button>"
        )
        c.reply_timeout = 0.8
        with patch("rayneo.browser_auto.allowed_url", return_value=True):
            with self.assertRaisesRegex(RuntimeError, "未返回完整回复"):
                c.infer("web", "指令", "内容")
        self.assertEqual(p.evaluate("window.sent"), 1)


if __name__ == "__main__":
    unittest.main()
