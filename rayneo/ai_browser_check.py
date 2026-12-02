"""Offline browser fixture for the packaged application self-check."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from threading import Thread
from unittest.mock import patch

from .browser_auto import BrowserAutoClient, WEB_URLS
from .browser_runtime import installed_browser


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


def check_login(client, folder):
    class SignInSite(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Set-Cookie", "rayneo_fixture=1; Max-Age=3600; Path=/")
            self.end_headers()
            self.wfile.write(b"<!doctype html><title>RayNeo sign-in fixture</title>")

        def log_message(self, *_):
            pass

    channel = next(
        (name for name in ("msedge", "chrome") if installed_browser(name)), "chromium"
    )
    spawn = subprocess.Popen

    def offline_browser(command, **kwargs):
        if not any(str(arg).startswith("--user-data-dir=") for arg in command):
            return spawn(command, **kwargs)
        assert not any(
            flag in arg
            for flag in ("--no-sandbox", "--enable-automation", "--remote-debugging")
            for arg in command
        )
        switches = ["--headless", "--dump-dom"]
        if os.name != "nt":
            switches.append("--no-sandbox")  # Offline Linux CI container only.
        return spawn([command[0], *switches, *command[1:]], **kwargs)

    with ThreadingHTTPServer(("127.0.0.1", 0), SignInSite) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            page = f"http://127.0.0.1:{server.server_port}/"
            with patch.dict(WEB_URLS, {client.provider: page}):
                with patch("rayneo.browser_auto.subprocess.Popen", offline_browser):
                    client.login(lambda: False)
                assert (folder / "browser.txt").read_text() == channel
                # A fresh Playwright process must be able to reuse the cookie
                # saved by the normal browser, before visiting the fixture again.
                with patch.dict(WEB_URLS, {client.provider: "about:blank"}):
                    client.open()
                if os.name == "nt":
                    client.page.goto("chrome://version/")
                    assert (
                        "--no-sandbox"
                        not in client.page.locator("#command_line").inner_text()
                    )
                assert any(
                    cookie["name"] == "rayneo_fixture" and cookie["value"] == "1"
                    for cookie in client.context.cookies(page)
                )
        finally:
            server.shutdown()
            thread.join()


def run_browser_check(request, progress):
    from .gpt_job import _analyze

    provider = request["provider"]
    client = BrowserAutoClient(provider, progress)
    client.channels = ("chromium",)
    client.headless = True
    client.chromium_sandbox = os.name == "nt"
    client.reply_timeout = 25
    with (
        TemporaryDirectory(prefix="rayneo_browser_check_") as folder,
        patch("rayneo.browser_auto.profile_path", return_value=Path(folder)),
        patch.dict(WEB_URLS, {provider: "about:blank"}),
        patch("rayneo.browser_auto.allowed_url", lambda _, url: url == "about:blank"),
    ):
        try:
            if request["task"] == "browser_login":
                check_login(client, Path(folder))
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
