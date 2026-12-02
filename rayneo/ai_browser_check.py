"""Offline browser fixture for the packaged application self-check."""

from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from .browser_auto import BrowserAutoClient, WEB_URLS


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
    from .gpt_job import _analyze

    def browser_progress(value, message):
        progress(value, message)
        if value == 5 and request["task"] == "browser_login":
            client.page.close()

    provider = request["provider"]
    client = BrowserAutoClient(provider, browser_progress)
    client.channels = ("chromium",)
    client.headless = True
    client.reply_timeout = 25
    with (
        TemporaryDirectory(prefix="rayneo_browser_check_") as folder,
        patch("rayneo.browser_auto.profile_path", return_value=Path(folder)),
        patch.dict(WEB_URLS, {provider: "about:blank"}),
        patch("rayneo.browser_auto.allowed_url", lambda _, url: url == "about:blank"),
    ):
        try:
            if request["task"] == "browser_login":
                client.login(lambda: False)
                assert (Path(folder) / "browser.txt").read_text() == "chromium"
                return {"web_login_closed": True}

            client.open()
            client.context.route("**/*", lambda route: route.abort())
            client.page.set_content(CHAT_FIXTURE)
            if request.get("stall"):
                client.page.evaluate("window.stall = true")
            result = _analyze(client, request, progress)
            assert client.page.locator("main > article").count() == 2
            return result
        finally:
            client.close()
