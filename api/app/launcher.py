"""All-in-one standalone launcher for Colab GPU Studio.

Starts the FastAPI web server, background task worker, and timeout watchdog
together in one command. Automatically generates `.env` on first launch.
"""

from __future__ import annotations

import argparse
import os
import secrets
import signal
import subprocess
import sys
import tempfile
import time
import webbrowser
from pathlib import Path

from dotenv import dotenv_values


def _ensure_env(root: Path, host: str, port: int, site_url: str | None) -> dict[str, str]:
    env_path = root / ".env"
    if not env_path.exists():
        from cryptography.fernet import Fernet

        resolved_url = (site_url or f"http://127.0.0.1:{port}").rstrip("/")
        password = secrets.token_urlsafe(18)
        values = {
            "ENVIRONMENT": "production",
            "SITE_URL": resolved_url,
            "DATABASE_URL": "sqlite:///./data/studio.db",
            "DATA_DIR": "./data",
            "STUDIO_PASSWORD": password,
            "ENCRYPTION_KEY": Fernet.generate_key().decode(),
            "SESSION_SECRET": secrets.token_urlsafe(48),
            "STUDIO_API_TOKEN": secrets.token_urlsafe(40),
            "GPU_AGENT_TOKEN": secrets.token_urlsafe(40),
            "GPU_AGENT_OWNER_ID": "owner",
            "GPU_REAL_ENABLED": "0",
            "GPU_STORAGE": "local",
            "STUDIO_TIMEZONE": "Asia/Shanghai",
            "GPU_DAILY_UNITS": "",
            "GPU_UNIT_RATE": "",
            "GPU_GOOGLE_CLIENT_ID": "",
            "GPU_GOOGLE_CLIENT_SECRET": "",
            "GPU_GOOGLE_REDIRECT_URI": "",
            "BIND_IP": host,
            "BIND_PORT": str(port),
        }
        fd = os.open(env_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write("\n".join(f"{k}={v}" for k, v in values.items()) + "\n")
        print("=" * 64)
        print("  首次启动：已自动生成配置文件 .env")
        print(f"  初始登录密码 (STUDIO_PASSWORD): {password}")
        print("  （密码保存在当前目录 .env 文件中，可随时查看或修改）")
        print("=" * 64)

    return {key: value for key, value in dotenv_values(env_path).items() if value is not None}


def main() -> None:
    parser = argparse.ArgumentParser(description="Colab GPU Studio 一键启动器")
    parser.add_argument("--host", default=os.getenv("BIND_IP", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.getenv("BIND_PORT", "8788")))
    parser.add_argument("--site-url", default=None)
    parser.add_argument("--no-browser", action="store_true", help="启动后不自动打开浏览器")
    parser.add_argument("--self-test", action="store_true", help="启动自检通过后自动退出（用于打包验收）")
    args = parser.parse_args()

    root = Path(__file__).resolve().parents[2]
    os.chdir(root)
    (root / "data").mkdir(parents=True, exist_ok=True)
    config = _ensure_env(root, args.host, args.port, args.site_url)

    child_env = {**os.environ, **config}
    site_pkgs = root / "runtime" / "site-packages"
    if site_pkgs.is_dir():
        child_env["PYTHONPATH"] = f"{root / 'api'}{os.pathsep}{site_pkgs}"
    else:
        child_env["PYTHONPATH"] = str(root / "api")
    child_env["PYTHONDONTWRITEBYTECODE"] = "1"

    py = sys.executable
    cmds = [
        [py, "-m", "uvicorn", "app.main:app", "--host", args.host, "--port", str(args.port), "--no-access-log"],
        [py, "-m", "app.worker", "worker"],
        [py, "-m", "app.worker", "watchdog", "--interval", "5"],
    ]

    procs: list[subprocess.Popen] = []
    proxy_process: subprocess.Popen | None = None

    def _shutdown(*_a, exit_code=0):
        children = [*procs, proxy_process] if proxy_process else procs
        for p in children:
            if p.poll() is None:
                p.terminate()
        for p in children:
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()
        raise SystemExit(exit_code)

    signal.signal(signal.SIGINT, _shutdown)
    signal.signal(signal.SIGTERM, _shutdown)

    proxy_cmd = None
    proxy_env = {key.upper(): value for key, value in child_env.items()}
    if (proxy_env.get("COLAB_PROXY_URL", "").strip()
            and proxy_env.get("COLAB_PROXY_HOST", "127.0.0.1").strip().lower() in {"localhost", "127.0.0.1"}
            and child_env.get("STUDIO_OFFLINE_TEST") != "1"
            and proxy_env.get("ENVIRONMENT") != "offline-test"):
        proxy_cmd = [py, "-m", "app.gpu.colab_proxy"]
        with tempfile.TemporaryDirectory(prefix="studio-colab-proxy-") as directory:
            marker = Path(directory) / "ready"
            proxy_process = subprocess.Popen(
                [*proxy_cmd, "--ready-file", str(marker)], cwd=root, env=child_env,
            )
            deadline = time.monotonic() + 40
            while proxy_process.poll() is None and time.monotonic() < deadline:
                if marker.is_file():
                    try:
                        probe = subprocess.run(
                            [*proxy_cmd, "--check-ready"], cwd=root, env=child_env,
                            stderr=subprocess.DEVNULL, timeout=4,
                        )
                        if probe.returncode == 0 and proxy_process.poll() is None:
                            break
                    except subprocess.TimeoutExpired:
                        pass
                time.sleep(0.25)
            else:
                print("Colab 代理未就绪，请查看网关日志。", file=sys.stderr)
                _shutdown(exit_code=1)

    for cmd in cmds:
        procs.append(subprocess.Popen(cmd, cwd=root, env=child_env))

    url = f"http://127.0.0.1:{args.port}" if args.host in {"0.0.0.0", "127.0.0.1", "localhost"} else f"http://{args.host}:{args.port}"
    print(f"正在启动 Colab GPU Studio ({url}) ...")

    import urllib.request

    ready = False
    for _ in range(40):
        if any(p.poll() is not None for p in procs):
            _shutdown(exit_code=1)
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{args.port}/api/health", timeout=2) as resp:
                if resp.status == 200:
                    ready = True
                    break
        except Exception:
            time.sleep(0.5)

    if not ready:
        print("启动超时，请检查端口是否被占用。", file=sys.stderr)
        _shutdown(exit_code=1)

    print(f"Colab GPU Studio 已就绪：{url}")
    print("按 Ctrl+C 可停止全部服务。")

    if args.self_test:
        print("SELF_TEST_OK")
        _shutdown()

    if not args.no_browser:
        try:
            webbrowser.open(url)
        except Exception:
            pass

    while True:
        for p in procs:
            if p.poll() is not None:
                _shutdown(exit_code=1)
        if proxy_cmd and proxy_process is not None and proxy_process.poll() not in (None, 2):
            time.sleep(5)
            proxy_process = subprocess.Popen(proxy_cmd, cwd=root, env=child_env)
        time.sleep(1)


if __name__ == "__main__":
    main()
