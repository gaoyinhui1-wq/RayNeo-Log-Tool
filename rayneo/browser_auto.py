"""Submit and collect the two turns in the selected provider's visible chat."""

import json
import os
import re
import time
import uuid
from pathlib import Path
from urllib.parse import urlsplit
from .browser_runtime import (
    bundled_browser_directory,
    installed_browser,
    load_browser_automation,
    start_login_browser,
)
from .web_account import WEB_URLS

DOMAINS = {
    "GPT": ("chatgpt.com",),
    "DeepSeek": ("chat.deepseek.com",),
    "豆包": ("doubao.com",),
    "千问": ("qianwen.com", "tongyi.aliyun.com"),
    "Kimi": ("kimi.com", "kimi.ai"),
    "Gemini": ("gemini.google.com",),
    "Claude": ("claude.ai",),
    "Grok": ("grok.com",),
}
COMPOSERS = (
    '[data-testid="chat_input_input"] textarea',
    '[data-testid="chat_input_input"][contenteditable="true"]',
    "#prompt-textarea",
    "#mobile-composer-prompt",
    'textarea[data-testid*="chat"]',
    '[contenteditable="true"][role="textbox"]',
    'div.ProseMirror[contenteditable="true"]',
    'div.ql-editor[contenteditable="true"]',
    "textarea",
    '[contenteditable="true"]',
)
SEND = (
    'button[data-testid="send_button"]',
    'button[data-testid="send-button"]',
    'button[data-testid="send-message"]',
    'button[data-testid="composer-send-button"]',
    'button[data-testid="chat_input_send_button"]',
    'button[aria-label="发送"]',
    'button[aria-label="发送消息"]',
    'button[aria-label="Send message"]',
    'button[aria-label="Send"]',
    'button[title="发送"]',
    'button[title="Send message"]',
    '[role="button"][aria-label="发送"]',
)
GENERATING = (
    'button[data-testid="stop-button"]',
    'button[aria-label="Stop generating"]',
    'button[aria-label="停止生成"]',
    'button[title="停止生成"]',
)
ASSISTANT_MESSAGES = (
    '[data-message-author-role="assistant"], [data-role="assistant"], '
    '[data-testid="assistant-message"], model-response'
)
COMPOSER_VALUE = """e => ({
    text: typeof e.value === 'string' ? e.value : e.innerText,
    dom: typeof e.value === 'string' ? null : e.textContent,
    limit: e.maxLength >= 0 ? e.maxLength : null
})"""


class ComposerRejected(RuntimeError):
    """The draft did not fit, and no submission was attempted."""

    def __init__(self, available=None):
        super().__init__("网页输入框未能完整保留分析材料，提交已停止。")
        self.available = available


def utf16_length(text):
    return len(text.encode("utf-16-le", errors="surrogatepass")) // 2


def _newlines(text):
    return text.replace("\r\n", "\n").replace("\r", "\n").replace("\u00a0", " ")


def _visible_lines(text):
    return [line for line in _newlines(text).split("\n") if line.strip()]


def _draft_matches(draft, prompt):
    expected = _newlines(prompt)
    observed = _newlines(draft["text"])
    if draft["dom"] is None:
        return observed.rstrip("\n") == expected.rstrip("\n")
    lines = _visible_lines(observed)
    wanted = _visible_lines(expected)
    if lines == wanted:
        return True
    # Chromium may fold displayed tabs and spaces while retaining the original
    # text nodes. Check both the visible line boundaries and the actual nodes.
    return [re.sub(r"[ \t]+", " ", line).strip() for line in lines] == [
        re.sub(r"[ \t]+", " ", line).strip() for line in wanted
    ] and _newlines(draft["dom"]).replace("\n", "") == expected.replace("\n", "")


def allowed_url(provider, url):
    p = urlsplit(url)
    host = p.hostname or ""
    return p.scheme == "https" and any(
        host == d or host.endswith("." + d) for d in DOMAINS[provider]
    )


def profile_path(provider):
    slug = {
        "GPT": "gpt",
        "DeepSeek": "deepseek",
        "豆包": "doubao",
        "千问": "qwen",
        "Kimi": "kimi",
        "Gemini": "gemini",
        "Claude": "claude",
        "Grok": "grok",
    }[provider]
    return (
        Path(os.environ.get("LOCALAPPDATA", str(Path.home())))
        / "RayNeoLogTool"
        / "browser_profiles"
        / slug
    )


def preferred_browser(folder):
    try:
        return (folder / "browser.txt").read_text(encoding="ascii").strip()
    except (OSError, UnicodeError):
        return ""


def remember_browser(folder, channel):
    # The same installed browser must reopen this profile after sign-in.
    (folder / "browser.txt").write_text(channel, encoding="ascii")


def extract_reply(visible_text, marker, stage):
    """Accept only a complete JSON reply with this round's random boundaries."""
    start, end = "RAYNEO_BEGIN_" + marker, "RAYNEO_END_" + marker
    # The input prompt also contains these boundaries, but not a valid JSON
    # object between them. Never accept the example or a previous turn.
    for match in reversed(
        list(
            re.finditer(
                re.escape(start) + r"\s*([\s\S]*?)\s*" + re.escape(end), visible_text
            )
        )
    ):
        if reply := _reply_json(match.group(1), stage):
            return reply
    return None


def _reply_json(text, stage):
    candidate = re.sub(r"^```(?:json)?\s*|\s*```$", "", text.strip(), flags=re.I)
    try:
        obj = json.loads(candidate)
    except (ValueError, TypeError):
        return None
    if not isinstance(obj, dict):
        return None
    if stage == 1 and not isinstance(obj.get("terms"), list):
        return None
    if stage > 1 and not all(
        isinstance(obj.get(k), str) and obj[k].strip()
        for k in ("analysis", "conclusion")
    ):
        return None
    return json.dumps(obj, ensure_ascii=False)


class BrowserAutoClient:
    web_ui = True
    reply_timeout = 180
    composer_timeout = 90
    submit_timeout = 12
    headless = False
    channels = ("msedge", "chrome", "chromium")
    chromium_sandbox = True

    def __init__(self, provider, progress=lambda *_: None):
        self.provider, self.progress = provider, progress
        self.round = 0
        self.pw = None
        self.context = None
        self.page = None

    def open(self):
        if self.context is not None:
            return
        sync_playwright = load_browser_automation()
        self.progress(20, f"正在连接 {self.provider}…")
        self.pw = sync_playwright().start()
        folder = profile_path(self.provider)
        folder.mkdir(parents=True, exist_ok=True)
        preferred = preferred_browser(folder)
        channels = list(dict.fromkeys([preferred, *self.channels]))
        for channel in channels:
            if channel not in ("msedge", "chrome", "chromium"):
                continue
            try:
                executable = (
                    Path(self.pw.chromium.executable_path)
                    if channel == "chromium"
                    else installed_browser(channel)
                )
                if channel == "chromium" and not executable.is_file():
                    continue
                self.context = self.pw.chromium.launch_persistent_context(
                    str(folder / channel),
                    channel=channel if channel != "chromium" else None,
                    headless=self.headless,
                    chromium_sandbox=self.chromium_sandbox,
                    timeout=15_000,
                    no_viewport=True,
                    executable_path=executable,
                )
            except Exception:
                if channel == preferred:
                    self.close()
                    raise RuntimeError(
                        f"{self.provider} 的账号窗口未能启动。关闭已有账号窗口后再试。"
                    ) from None
                continue
            try:
                remember_browser(folder, channel)
            except OSError:
                pass
            break
        if self.context is None:
            self.close()
            if bundled_browser_directory() and not bundled_browser_directory().is_dir():
                raise RuntimeError(
                    "账号窗口找不到 browser 文件夹。请完整解压新版 ZIP。"
                )
            raise RuntimeError(
                f"{self.provider} 的账号窗口无法启动。请关闭已有账号窗口后重试。"
            )
        self.page = (
            self.context.pages[0] if self.context.pages else self.context.new_page()
        )
        self.page.set_default_timeout(3000)
        try:
            self.page.goto(
                WEB_URLS[self.provider], wait_until="domcontentloaded", timeout=45000
            )
        except Exception:
            self.close()
            raise RuntimeError(f"暂时连不上 {self.provider}，请检查网络。") from None

    def close(self):
        if self.context is not None:
            try:
                self.context.close()
            except Exception:
                pass
        if self.pw is not None:
            try:
                self.pw.stop()
            except Exception:
                pass
        self.context = self.pw = self.page = None

    def check(self, cancelled):
        if cancelled():
            raise InterruptedError()
        if self.page is None or self.page.is_closed():
            raise RuntimeError("浏览器已关闭，分析未完成。")

    def login(self, cancelled):
        if cancelled():
            raise InterruptedError()
        folder = profile_path(self.provider)
        folder.mkdir(parents=True, exist_ok=True)
        preferred = preferred_browser(folder)
        system_channels = ("msedge", "chrome")
        channels = (
            (preferred, *system_channels)
            if preferred in system_channels
            else system_channels
        )
        for channel in dict.fromkeys(channels):
            if executable := installed_browser(channel):
                break
        else:
            channel = "chromium"
            with load_browser_automation()() as pw:
                executable = Path(pw.chromium.executable_path)
            if not executable.is_file():
                raise RuntimeError(
                    "请完整解压便携版，或用已安装的 Edge 或 Chrome 登录。"
                )
        profile = folder / channel
        browser_name = {"msedge": "Edge", "chrome": "Chrome", "chromium": "随包浏览器"}[
            channel
        ]
        try:
            process = start_login_browser(
                [
                    str(executable),
                    f"--user-data-dir={profile}",
                    "--disable-background-mode",
                    "--no-first-run",
                    "--new-window",
                    WEB_URLS[self.provider],
                ]
            )
        except OSError as exc:
            code = getattr(exc, "winerror", None) or exc.errno or "未知"
            raise RuntimeError(
                f"{browser_name} 无法启动（系统错误 {code}）。"
            ) from None
        self.progress(5, f"登录 {self.provider} 后关闭这次打开的浏览器窗口。")
        while process.poll() is None:
            if cancelled():
                raise InterruptedError()
            time.sleep(0.2)
        if process.returncode != 0:
            code = process.returncode & 0xFFFFFFFF
            raise RuntimeError(f"{browser_name} 登录窗口退出（代码 0x{code:08X}）。")
        remember_browser(folder, channel)

    @staticmethod
    def one_visible(page, selectors, editable=False):
        for selector in selectors:
            found = page.locator(selector)
            candidates = []
            for i in range(min(found.count(), 20)):
                item = found.nth(i)
                try:
                    if (
                        item.is_visible()
                        and item.is_enabled()
                        and (not editable or item.is_editable())
                    ):
                        candidates.append(item)
                except Exception:
                    continue
            if len(candidates) == 1:
                return candidates[0]
        return None

    def composer(self, cancelled):
        until = time.monotonic() + self.composer_timeout
        self.progress(22 if self.round == 0 else 70, f"等待 {self.provider} 就绪…")
        while time.monotonic() < until:
            self.check(cancelled)
            if urlsplit(self.page.url).hostname in {
                "accounts.google.com",
                "auth.openai.com",
            }:
                raise RuntimeError(f"请先用工具栏的「登录{self.provider}」完成登录。")
            if allowed_url(self.provider, self.page.url):
                if self.challenge():
                    raise RuntimeError(f"{self.provider} 需要验证。请先完成账号登录。")
                if self.one_visible(self.page, GENERATING) is None:
                    item = self.one_visible(self.page, COMPOSERS, True)
                    if item is not None:
                        return item
            time.sleep(0.4)
        raise RuntimeError(
            f"{self.provider} 的聊天输入框未就绪。请先确认账号登录和当前模型。"
        )

    def challenge(self):
        for selector in (
            'iframe[src*="captcha"]',
            'iframe[src*="recaptcha"]',
            'iframe[src*="hcaptcha"]',
            '[id="captcha_container"]',
        ):
            items = self.page.locator(selector)
            for i in range(min(items.count(), 10)):
                if items.nth(i).is_visible():
                    return True
        return False

    def _reject_draft(self, composer, draft, prompt, url, overhead):
        # Only clear the same, still unsubmitted draft on the original page.
        if self.page.url != url or not allowed_url(self.provider, url):
            raise RuntimeError("网页已跳转，已停止提交。")
        if composer.evaluate(COMPOSER_VALUE) != draft:
            raise RuntimeError("网页输入框内容发生变化，已停止提交。")
        composer.fill("")
        if composer.evaluate(COMPOSER_VALUE)["text"].strip():
            raise RuntimeError("网页未能清空未发送的草稿。请清空输入框后重新分析。")
        actual = "\n".join(_visible_lines(draft["text"]))
        expected = "\n".join(_visible_lines(prompt))
        limit = draft["limit"]
        if (
            limit is None
            and actual
            and len(actual) < len(expected)
            and expected.startswith(actual)
        ):
            limit = utf16_length(draft["text"])
        raise ComposerRejected(None if limit is None else max(0, limit - overhead))

    def infer(self, model, instructions, text, cancelled=lambda: False):
        if cancelled():
            raise InterruptedError()
        self.open()
        self.check(cancelled)
        marker = uuid.uuid4().hex
        prompt = (
            instructions
            + "\n\n以下是本轮分析材料：\n"
            + text
            + (
                "\n\n请直接输出本轮完整 JSON，首行单独写 RAYNEO_BEGIN_"
                + marker
                + "，末行单独写 RAYNEO_END_"
                + marker
                + "。两个标记之间只写一个 JSON 对象；不要复述问题。"
            )
        )
        composer = self.composer(cancelled)
        self.check(cancelled)
        url = self.page.url
        if not allowed_url(self.provider, url):
            raise RuntimeError("网页已跳转，不发送日志。")
        overhead = utf16_length(prompt) - utf16_length(text)
        # Retry stays on the unsent side of this boundary.
        try:
            existing = composer.evaluate(COMPOSER_VALUE)
            if existing["text"].strip():
                raise RuntimeError("输入框中已有草稿，请在浏览器清空草稿后重新分析。")
            limit = existing["limit"]
            if limit is not None and utf16_length(prompt) > limit:
                raise ComposerRejected(max(0, limit - overhead))
            previous_assistant_count = self.page.locator(ASSISTANT_MESSAGES).count()
            composer.fill(prompt)
            # Allow editors to apply their input handler before checking what
            # would actually be submitted.
            for _ in range(2):
                self.check(cancelled)
                time.sleep(0.06)
            send = self.one_visible(self.page, SEND)
            draft = composer.evaluate(COMPOSER_VALUE)
            if not _draft_matches(draft, prompt):
                self._reject_draft(composer, draft, prompt, url, overhead)
        except InterruptedError:
            raise
        except RuntimeError:
            raise
        except Exception:
            raise RuntimeError(
                f"无法确认 {self.provider} 输入框中的分析材料，已停止提交。"
            ) from None
        self.check(cancelled)
        if (
            self.page.url != url
            or not allowed_url(self.provider, url)
            or self.challenge()
        ):
            raise RuntimeError("网页跳转或要求验证，未发送。")
        self.round += 1
        try:
            if send is not None:
                send.click()
            else:
                composer.press("Enter")
        except Exception:
            raise RuntimeError(
                "网页提交状态不明确，未重试，请在浏览器中确认。"
            ) from None
        # A disabled button or Enter configured as a newline must not cause
        # minutes of silent waiting or a second accidental submission.
        submit_deadline = time.monotonic() + self.submit_timeout
        while time.monotonic() < submit_deadline:
            self.check(cancelled)
            if not allowed_url(self.provider, self.page.url):
                raise RuntimeError("网页已跳转，停止分析。")
            try:
                current = composer.evaluate(COMPOSER_VALUE, timeout=1000)
                if not current["text"].strip():
                    break
            except Exception:
                # A replaced composer can follow a successful submission, but
                # is not proof that the message went through.
                replacement = self.one_visible(self.page, COMPOSERS, True)
                if replacement is not None:
                    composer = replacement
            time.sleep(0.25)
        else:
            raise RuntimeError(
                "网页输入框未清空，发送未确认。请检查浏览器中的发送按钮或额度限制；不会重复发送。"
            )
        self.progress(
            24 if self.round == 1 else 78,
            f"{self.provider} · 等待第 {self.round}/2 轮回复…",
        )
        deadline = time.monotonic() + self.reply_timeout
        last = None
        stable = 0
        while time.monotonic() < deadline:
            self.check(cancelled)
            if not allowed_url(self.provider, self.page.url):
                raise RuntimeError("网页已离开官方聊天站点，停止分析。")
            if self.challenge():
                raise RuntimeError(f"{self.provider} 需要验证。请先完成账号登录。")
            # Locate only the unique end marker in visible chat content, then
            # read the smallest visible ancestor containing both markers.
            # Do not enumerate chat history, storage, cookies or hidden data.
            reply = None
            try:
                matches = self.page.get_by_text("RAYNEO_END_" + marker, exact=False)
                for i in reversed(range(min(matches.count(), 20))):
                    node = matches.nth(i)
                    if not node.is_visible():
                        continue
                    fragment = node.evaluate(
                        """(el, mark) => {
                      for(let i=0;el && i<9;i++,el=el.parentElement) {
                        const t=el.innerText || '';
                        if(t.includes('RAYNEO_BEGIN_'+mark) && t.includes('RAYNEO_END_'+mark)) return t;
                      } return '';
                    }""",
                        marker,
                        timeout=3000,
                    )
                    reply = extract_reply(fragment, marker, self.round)
                    if reply:
                        break
                if reply is None:
                    messages = self.page.locator(ASSISTANT_MESSAGES)
                    if (
                        messages.count() > previous_assistant_count
                        and messages.last.is_visible()
                    ):
                        reply = _reply_json(
                            messages.last.inner_text(timeout=1200), self.round
                        )
            except Exception:
                time.sleep(0.6)
                continue
            if reply and self.one_visible(self.page, GENERATING) is None:
                stable = stable + 1 if reply == last else 1
                last = reply
                if stable >= 3:
                    return reply
            else:
                stable = 0
                last = None
            time.sleep(0.8)
        raise RuntimeError(
            f"{self.provider} 第 {self.round}/2 轮未返回完整回复。可检查账号状态后重新分析。"
        )
