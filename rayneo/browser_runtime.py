"""Load the browser support shipped beside the frozen worker."""

import os
from pathlib import Path
import shutil
import subprocess
import sys

from . import __version__

_WINDOWS_BROWSER_PATHS = {
    "msedge": "Microsoft/Edge/Application/msedge.exe",
    "chrome": "Google/Chrome/Application/chrome.exe",
}


def start_login_browser(command):
    """Launch a browser outside the frozen application's DLL search path."""
    options = {
        "cwd": Path(command[0]).parent,
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.DEVNULL,
        "stderr": subprocess.DEVNULL,
    }
    if os.name != "nt":
        return subprocess.Popen(command, start_new_session=True, **options)
    if not getattr(sys, "frozen", False):
        return subprocess.Popen(command, **options)

    # PyInstaller adds its private directory to the Windows DLL search order.
    # A native Edge or Chrome process must load its own runtime DLLs.
    import ctypes
    from ctypes import wintypes

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    set_dll_directory = kernel.SetDllDirectoryW
    set_dll_directory.argtypes = [wintypes.LPCWSTR]
    set_dll_directory.restype = wintypes.BOOL
    if not set_dll_directory(None):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        return subprocess.Popen(command, **options)
    finally:
        set_dll_directory(sys._MEIPASS)


def installed_browser(channel):
    """Find the installed browser used for both login and analysis."""
    if os.name == "nt":
        relative = _WINDOWS_BROWSER_PATHS[channel]
        for name in (
            "LOCALAPPDATA",
            "PROGRAMFILES",
            "PROGRAMFILES(X86)",
            "PROGRAMW6432",
        ):
            if root := os.environ.get(name):
                path = Path(root) / relative
                if path.is_file():
                    return path
        return None
    name = {"msedge": "microsoft-edge", "chrome": "google-chrome"}[channel]
    found = shutil.which(name) or shutil.which(name + "-stable")
    return Path(found) if found else None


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
