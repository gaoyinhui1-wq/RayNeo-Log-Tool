"""Load the browser support shipped beside the frozen worker."""

import os
from pathlib import Path
import sys

from . import __version__


def bundled_browser_directory():
    if getattr(sys, "frozen", False):
        return Path(sys.executable).parent / "browser"
    return None


def load_browser_automation():
    browser = bundled_browser_directory()
    runtime = None
    if browser is not None:
        runtime = Path(sys._MEIPASS) / "browser_runtime"
        for relative in (
            "playwright/sync_api/__init__.py",
            "playwright/driver/node.exe",
            "playwright/driver/package/cli.js",
            "greenlet/__init__.py",
        ):
            if not (runtime / relative).is_file():
                raise RuntimeError(
                    f"便携版 {__version__} 缺少 _internal/browser_runtime/{relative}。"
                    "请完整解压新版 ZIP。"
                )
        os.environ["PLAYWRIGHT_BROWSERS_PATH"] = str(browser)
        os.environ.pop("PLAYWRIGHT_NODEJS_PATH", None)
        if str(runtime) not in sys.path:
            sys.path.insert(0, str(runtime))
    try:
        import greenlet
        import playwright
        from playwright.sync_api import sync_playwright
    except ImportError as exc:
        detail = f"{exc.name or 'Playwright'}：{exc}"[:240]
        if runtime is None:
            raise RuntimeError(
                f"当前运行的是源码版 {__version__}，这个 Python 环境未能加载账号组件。"
                f"请打开 Windows 便携版的 EXE，或在源码目录运行一次 install.bat。\n{detail}"
            ) from None
        raise RuntimeError(
            f"便携版 {__version__} 的账号组件加载失败。\n{detail}"
        ) from None
    if runtime is not None and any(
        not Path(module.__file__).resolve().is_relative_to(runtime.resolve())
        for module in (playwright, greenlet)
    ):
        raise RuntimeError(
            f"便携版 {__version__} 加载了外部账号组件。请从新版 EXE 启动。"
        )
    return sync_playwright
