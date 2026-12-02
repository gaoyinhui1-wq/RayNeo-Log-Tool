"""Explicit, visible dependency installation; never called during startup."""

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SOURCES = (
    "https://pypi.tuna.tsinghua.edu.cn/simple",
    "https://mirrors.aliyun.com/pypi/simple/",
    "https://pypi.org/simple",
)
VERIFY = (
    "import PyQt6.QtCore, PyQt6.QtWidgets, lz4.frame, cryptography, jwt, playwright.sync_api; "
    "from cryptography.hazmat.primitives.ciphers.aead import AESGCM"
)


def run_live(args, log):
    env = dict(
        os.environ, PYTHONUTF8="1", PYTHONIOENCODING="utf-8", PYTHONUNBUFFERED="1"
    )
    with subprocess.Popen(
        args,
        cwd=ROOT,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
    ) as proc:
        try:
            for line in proc.stdout:
                print(line, end="", flush=True)
                log.write(line)
                log.flush()
            return proc.wait()
        except KeyboardInterrupt:
            proc.kill()
            proc.wait()
            raise


def main():
    if sys.version_info < (3, 10):
        print("Python 3.10+ required.", flush=True)
        return 1
    if not (ROOT / "requirements.txt").is_file():
        print("requirements.txt missing. Extract the full tool first.", flush=True)
        return 1
    with (ROOT / "install.log").open("w", encoding="utf-8") as log:

        def note(message):
            print(message, flush=True)
            log.write(message + "\n")
            log.flush()

        try:
            for source in SOURCES:
                note("Installing dependencies from " + source)
                rc = run_live(
                    [
                        sys.executable,
                        "-m",
                        "pip",
                        "install",
                        "--disable-pip-version-check",
                        "--retries",
                        "1",
                        "--timeout",
                        "15",
                        "--progress-bar",
                        "off",
                        "-r",
                        "requirements.txt",
                        "-i",
                        source,
                    ],
                    log,
                )
                if rc == 0:
                    note("Checking installed modules...")
                    rc = run_live([sys.executable, "-c", VERIFY], log)
                    if rc:
                        return rc
                    note("Preparing the browser...")
                    return run_live(
                        [
                            sys.executable,
                            "-m",
                            "playwright",
                            "install",
                            "--no-shell",
                            "chromium",
                        ],
                        log,
                    )
                note("Source failed; trying next source if available.")
            return 1
        except KeyboardInterrupt:
            note("Installation cancelled.")
            return 130


if __name__ == "__main__":
    raise SystemExit(main())
