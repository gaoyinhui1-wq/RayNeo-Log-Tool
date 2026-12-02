"""Dispatch AI tasks inside the isolated job service."""

from time import monotonic

from .job_process import AnalysisProcess, JobCancelled, JobSession


class AIProcess(AnalysisProcess):
    def __init__(self, operation, **request):
        self.operation = operation
        super().__init__(
            # A regular browser can hand its login window to another process.
            # Completing the launcher task must not terminate that window.
            JobSession(process_tree=operation != "browser_login"),
            {
                "operation": "ai",
                "task": operation,
                **request,
            },
        )

    def run(self):
        try:
            result = self.session.execute(
                self.request, self.progress.emit, self._generation
            )
        except JobCancelled:
            result = {"cancelled": True}
        except Exception as exc:
            result = {"error": str(exc)[:500]}
        finally:
            self.session.stop()
        self.finished.emit(
            {"cancelled": True} if self.isInterruptionRequested() else result
        )


def execute_ai(request, progress):
    task = request["task"]
    provider = request["provider"]
    if task == "browser_self_test" or (
        task == "browser_login" and request.get("offline_fixture") is True
    ):
        from .ai_browser_check import run_browser_check

        return run_browser_check(request, progress)
    if task in ("browser_login", "browser_auto"):
        from .browser_auto import BrowserAutoClient

        client = BrowserAutoClient(provider, progress)
        try:
            if task == "browser_login":
                client.login(lambda: False)
                return {"web_login_launched": True}
            return _analyze(client, request, progress)
        finally:
            client.close()

    if provider == "GPT":
        from .chatgpt_plan import PlanClient

        client = PlanClient()
        if task == "logout":
            return {"logout": client.sign_out()}
        if task == "login":
            progress(15, "请在浏览器完成账号授权…")
            client.sign_in(request.get("client_id"))
        if task in ("models", "login"):
            return {"models": client.models(), "email": client.current.get("email", "")}
    else:
        from .ai_providers import APIClient, ProviderStore

        config = ProviderStore().get(provider)
        config.update(request["api_options"])
        client = APIClient(provider, config)
    return _analyze(client, request, progress)


def _analyze(client, request, progress):
    from .gpt_analysis import analyze

    started = monotonic()
    result = analyze(
        client,
        request["model"],
        request["paths"],
        request["question"],
        request["scope"],
        progress=progress,
    )
    result["analysis_seconds"] = monotonic() - started
    return result
