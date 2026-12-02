"""Official Sign in with ChatGPT (local tool OAuth), no API key or Codex."""

import base64
import hashlib
import json
import os
import secrets
import time
import uuid
import webbrowser
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import urlencode, urlsplit, parse_qs
from urllib.request import Request, build_opener, HTTPRedirectHandler
from urllib.error import HTTPError

AUTH = "https://auth.openai.com"
RESOURCE = "https://api.openai.com/v1"
SCOPE = "chatgpt.tokens.use.direct"


def b64(data):
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def _plan_error(code):
    if code == "subscription_sharing_usage_limit_exceeded":
        return "GPT 套餐授权额度已用完。可等额度恢复，或切换到「账号登录」使用网页。"
    return ""


def _http(url, data=None, token=None, form=False):
    headers = {"Accept": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    if data is not None:
        headers["Content-Type"] = (
            "application/x-www-form-urlencoded" if form else "application/json"
        )
        data = (
            urlencode(data) if form else json.dumps(data, ensure_ascii=False)
        ).encode()
    try:
        return build_opener(NoRedirect()).open(
            Request(url, data=data, headers=headers), timeout=60
        )
    except HTTPError as exc:
        try:
            obj = json.loads(exc.read(65536))
            err = obj.get("error", {})
            code = err.get("code") or err.get("type") if isinstance(err, dict) else err
        except Exception:
            code = None
        finally:
            exc.close()
        raise RuntimeError(
            _plan_error(code)
            or f"ChatGPT 请求失败 HTTP {exc.code} ({code or 'unknown'})。"
        ) from None


def _json(url, data=None, token=None, form=False):
    with _http(url, data, token, form) as response:
        return json.load(response)


def _validate_id(token, client, nonce):
    import jwt

    keys = jwt.PyJWKClient(AUTH + "/.well-known/jwks.json", timeout=15)
    claims = jwt.decode(
        token,
        keys.get_signing_key_from_jwt(token).key,
        algorithms=["RS256"],
        audience=client,
        issuer=AUTH,
        options={"require": ["exp", "iat", "sub", "nonce"]},
    )
    if not secrets.compare_digest(str(claims["nonce"]), nonce):
        raise RuntimeError("登录 nonce 校验失败")
    if claims.get("azp", client) != client:
        raise RuntimeError("登录客户端不匹配")
    return claims


def _protect(data, decrypt=False):
    """Windows DPAPI: tokens stay protected by the current Windows user."""
    import ctypes as c
    from ctypes import wintypes as w

    class Blob(c.Structure):
        _fields_ = [("cbData", w.DWORD), ("pbData", c.POINTER(c.c_ubyte))]

    buf = (c.c_ubyte * len(data)).from_buffer_copy(data)
    src, dst = Blob(len(data), buf), Blob()
    crypt = c.windll.crypt32
    fn = crypt.CryptUnprotectData if decrypt else crypt.CryptProtectData
    if not fn(c.byref(src), None, None, None, None, 1, c.byref(dst)):
        raise OSError("Windows 凭据保护失败")
    try:
        return c.string_at(dst.pbData, dst.cbData)
    finally:
        c.windll.kernel32.LocalFree(c.cast(dst.pbData, c.c_void_p))


class PlanClient:
    def __init__(self, directory=None):
        self.root = Path(
            directory
            or (
                Path(os.environ.get("LOCALAPPDATA", Path.home()))
                / "RayNeoLogTool"
                / "chatgpt"
            )
        )
        self.root.mkdir(parents=True, exist_ok=True)
        self.host_file = self.root / "host-id.txt"
        if not self.host_file.exists():
            self.host_file.write_text("urn:uuid:" + str(uuid.uuid4()), encoding="ascii")
        self.host_id = self.host_file.read_text(encoding="ascii").strip()
        self.file = self.root / "accounts.dpapi"
        self.accounts = {}
        self.active = None
        if os.name == "nt" and self.file.exists():
            try:
                obj = json.loads(_protect(self.file.read_bytes(), True))
                self.accounts, self.active = obj["accounts"], obj["active"]
            except Exception:
                raise RuntimeError(
                    "无法读取本机 ChatGPT 授权，请检查 Windows 用户或重置授权文件。"
                ) from None

    @property
    def current(self):
        return self.accounts.get(self.active, {})

    def save(self):
        if os.name == "nt":
            tmp = self.file.with_suffix(".tmp")
            tmp.write_bytes(
                _protect(
                    json.dumps(
                        {"accounts": self.accounts, "active": self.active}
                    ).encode()
                )
            )
            os.replace(tmp, self.file)

    def sign_in(self, client_id=None, cancelled=lambda: False):
        prior = self.accounts.get(client_id, {})
        state, nonce, verifier = (secrets.token_urlsafe(32) for _ in range(3))
        received = {}

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                p = urlsplit(self.path)
                if p.path != "/auth/callback":
                    self.send_error(404)
                    return
                args = {k: v[0] for k, v in parse_qs(p.query).items()}
                if not secrets.compare_digest(args.get("state", ""), state):
                    self.send_error(400)
                    return
                received.update(args)
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.end_headers()
                self.wfile.write(
                    "授权回调已收到，请返回 RayNeo Log Tool 查看结果。".encode()
                )

        with HTTPServer(("127.0.0.1", 0), Handler) as server:
            server.timeout = 0.5
            redirect = f"http://127.0.0.1:{server.server_port}/auth/callback"
            params = dict(
                client_id=client_id or "dynamic_agent_client",
                ext_agent_host_id=self.host_id,
                response_type="code",
                redirect_uri=redirect,
                scope="openid profile email offline_access resource.invoke " + SCOPE,
                resource=RESOURCE,
                state=state,
                nonce=nonce,
                code_challenge_method="S256",
                code_challenge=b64(hashlib.sha256(verifier.encode()).digest()),
            )
            if not client_id:
                params["agent_name_hint"] = "RayNeo Log Tool"
            elif prior.get("id_token"):
                params["id_token_hint"] = prior["id_token"]
            elif prior.get("email"):
                params["login_hint"] = prior["email"]
            if not webbrowser.open(
                AUTH + "/api/accounts/authorize?" + urlencode(params)
            ):
                raise RuntimeError("无法打开系统浏览器")
            deadline = time.monotonic() + 240
            while not received and time.monotonic() < deadline and not cancelled():
                server.handle_request()
        if cancelled():
            raise InterruptedError()
        if not received.get("code") or received.get("error"):
            raise RuntimeError("登录未完成或未授权")
        issued = received.get("client_id") or client_id
        if (
            not issued
            or not issued.startswith("oaiapp_")
            or (client_id and issued != client_id)
        ):
            raise RuntimeError("授权客户端不匹配")
        tok = _json(
            AUTH + "/api/accounts/oauth/token",
            dict(
                grant_type="authorization_code",
                client_id=issued,
                code=received["code"],
                code_verifier=verifier,
                redirect_uri=redirect,
                resource=RESOURCE,
            ),
            form=True,
        )
        claims = _validate_id(tok["id_token"], issued, nonce)
        if prior and prior["subject"] != claims["sub"]:
            raise RuntimeError("所选账号与授权账号不一致")
        entry = dict(
            client_id=issued,
            subject=claims["sub"],
            email=claims.get("email", "ChatGPT"),
            **{
                k: tok[k]
                for k in ("id_token", "access_token", "refresh_token")
                if k in tok
            },
            scopes=tok.get("scope", "").split(),
            expires_at=time.time() + int(tok.get("expires_in", 0)),
        )
        self.accounts[issued], self.active = entry, issued
        self.save()
        if SCOPE not in entry["scopes"]:
            raise RuntimeError("已登录，但未授权使用 ChatGPT 套餐；请重新授权。")
        return entry["email"]

    def token(self):
        p = self.current
        if not p.get("access_token") or SCOPE not in p.get("scopes", []):
            raise RuntimeError("请先点击 GPT 登录并授权使用 ChatGPT 套餐")
        if time.time() + 120 >= p["expires_at"]:
            tok = _json(
                AUTH + "/api/accounts/oauth/token",
                dict(
                    grant_type="refresh_token",
                    client_id=p["client_id"],
                    refresh_token=p["refresh_token"],
                    resource=RESOURCE,
                ),
                form=True,
            )
            p.update({k: tok[k] for k in ("access_token", "refresh_token") if k in tok})
            p["expires_at"] = time.time() + int(tok.get("expires_in", 0))
            if "scope" in tok:
                p["scopes"] = tok["scope"].split()
            self.save()
            if SCOPE not in p["scopes"]:
                raise RuntimeError("套餐权限已失效，请重新授权")
        return p["access_token"]

    def models(self):
        obj = _json(RESOURCE + "/models", token=self.token())
        return [
            (x["slug"], x.get("display_name", x["slug"]))
            for x in obj["models"]
            if x.get("visibility") == "list" and x.get("slug")
        ]

    def sign_out(self):
        p = self.current
        confirmed = True
        if p.get("refresh_token"):
            try:
                discovery = _json(AUTH + "/.well-known/openid-configuration")
                url = discovery["revocation_endpoint"]
                if (
                    urlsplit(url).scheme != "https"
                    or urlsplit(url).hostname != "auth.openai.com"
                ):
                    raise RuntimeError("异常撤销地址")
                with _http(
                    url,
                    dict(
                        token=p["refresh_token"],
                        token_type_hint="refresh_token",
                        client_id=p["client_id"],
                    ),
                    form=True,
                ):
                    pass
            except Exception:
                confirmed = False
        for k in ("access_token", "refresh_token", "id_token", "expires_at", "scopes"):
            p.pop(k, None)
        self.save()
        return confirmed

    def infer(self, model, instructions, text, cancelled=lambda: False):
        if cancelled():
            raise InterruptedError()
        body = dict(
            model=model,
            instructions=instructions,
            input=[dict(role="user", content=text)],
            store=False,
            stream=True,
        )
        parts, done = [], False
        with _http(RESOURCE + "/responses", body, self.token()) as stream:
            for line in stream:
                if cancelled():
                    raise InterruptedError()
                if not line.startswith(b"data:"):
                    continue
                value = line[5:].strip()
                if value == b"[DONE]":
                    break
                event = json.loads(value)
                kind = event.get("type")
                if kind == "response.output_text.delta":
                    parts.append(event.get("delta", ""))
                elif kind == "response.completed":
                    done = True
                    break
                elif kind in ("response.failed", "response.incomplete", "error"):
                    err = (
                        event.get("response", {}).get("error")
                        or event.get("error")
                        or {}
                    )
                    code = err.get("code", kind) if isinstance(err, dict) else kind
                    raise RuntimeError(_plan_error(code) or f"GPT 未完成（{code}）")
        if not done:
            raise RuntimeError("GPT 流式响应中断，未收到完成事件")
        return "".join(parts)
