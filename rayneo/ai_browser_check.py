"""Offline browser fixture for the packaged application self-check."""

import os
import shutil
from unittest.mock import patch

from .browser_auto import BrowserAutoClient, bundled_browser_directory


CHAT_FIXTURE = r"""<!doctype html><meta charset="utf-8">
<textarea id="prompt-textarea"></textarea>
<button aria-label="发送">发送</button><main></main>
<script>
const input = document.querySelector('textarea');
const send = document.querySelector('button');
send.onclick = () => {
  const prompt = input.value;
  const marker = prompt.match(/RAYNEO_BEGIN_([a-f0-9]+)/)?.[1];
  if (!marker) return;
  input.value = '';
  if (window.stall) return;
  const reply = document.createElement('article');
  reply.dataset.messageAuthorRole = 'assistant';
  const stop = document.createElement('button');
  stop.setAttribute('aria-label', '停止生成');
  stop.textContent = '停止';
  document.body.append(stop);
  const plan = prompt.includes('本轮只制定检索计划');
  const value = plan ? {terms: ['ANCS', 'reconnect', 'RSSI']} : {
    analysis: 'ANCS 订阅失败',
    conclusion: '检查订阅失败原因',
    evidence: [{id: 'F1:L3', reason: 'ANCS 失败记录'}]
  };
  // Round one omits the markers and streams an incomplete JSON first.
  reply.textContent = '{';
  document.querySelector('main').append(reply);
  setTimeout(() => {
    reply.innerText = plan ? JSON.stringify(value) :
      'RAYNEO_BEGIN_'+marker+'\n'+JSON.stringify(value)+'\nRAYNEO_END_'+marker;
    stop.remove();
  }, 350);
};
</script>"""


def run_browser_check(request, progress):
    from playwright.sync_api import sync_playwright
    from .gpt_job import _analyze

    directory = bundled_browser_directory()
    if directory is not None:
        assert directory.is_dir(), "Missing packaged Chromium"
        os.environ["PLAYWRIGHT_BROWSERS_PATH"] = str(directory)

    with sync_playwright() as playwright:
        executable = playwright.chromium.executable_path
        if not os.path.isfile(executable) and directory is None:
            executable = shutil.which("chromium")
        if not executable or not os.path.isfile(executable):
            raise RuntimeError("Chromium is required for the browser smoke check")
        browser = playwright.chromium.launch(executable_path=executable, headless=True)
        try:
            page = browser.new_page()
            page.context.route("**/*", lambda route: route.abort())
            page.set_content(CHAT_FIXTURE)
            if request.get("stall"):
                page.evaluate("window.stall = true")
            client = BrowserAutoClient(request["provider"], progress)
            client.page, client.context = page, page.context
            client.reply_timeout = 25
            with patch(
                "rayneo.browser_auto.allowed_url", lambda _, url: url == "about:blank"
            ):
                result = _analyze(client, request, progress)
            assert page.locator("main > article").count() == 2
            return result
        finally:
            browser.close()
