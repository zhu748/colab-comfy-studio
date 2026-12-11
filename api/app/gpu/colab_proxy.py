"""Studio's shared TURN/SSTP gateway for Google HTTP and WebSocket clients."""

from __future__ import annotations

import argparse
import hmac
import ipaddress
import json
import os
import re
import shutil
import socket
import tempfile
from pathlib import Path
from urllib.parse import parse_qsl, unquote, urlsplit

from app.config import settings

BRIDGE_USERNAME = "studio"
BRIDGE_BINARY = "colab-proxy-bridge"
DEFAULT_PORTS = {"turn": 3478, "turns": 5349, "sstp": 443}


def enabled() -> bool:
    return bool(settings.colab_proxy_url.get_secret_value().strip()) and not (
        os.getenv("STUDIO_OFFLINE_TEST") == "1" or settings.environment == "offline-test"
    )


def _bridge_password() -> str:
    if not settings.encryption_key:
        raise ValueError("使用 COLAB_PROXY_URL 需要先配置 ENCRYPTION_KEY")
    return hmac.digest(settings.encryption_key.encode(), b"colab-proxy-socks-v1", "sha256").hex()


def proxy_options() -> dict[str, str]:
    """Both httpx and websockets accept an explicit SOCKS5 proxy URL."""
    if not enabled():
        return {}
    host = settings.colab_proxy_host.strip()
    if not host or not re.fullmatch(r"[a-zA-Z0-9_.-]+", host):
        raise ValueError("COLAB_PROXY_HOST 必须是网关的主机名或 IPv4 地址")
    return {"proxy": f"socks5h://{BRIDGE_USERNAME}:{_bridge_password()}@{host}:{settings.colab_proxy_port}"}


def _node_host(host: str) -> str:
    if not host or "%" in host:
        raise ValueError
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        name = host.encode("idna").decode("ascii").lower()
        labels = name.removesuffix(".").split(".")
        if len(name.removesuffix(".")) > 253 or any(
            not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels
        ):
            raise ValueError from None
        return name


def parse_node(value: str) -> dict:
    """Convert a node URI to the bridge's JSON configuration without exposing credentials."""
    value = re.sub(r"^(turns?):(?!//)", r"\1://", value.strip(), flags=re.IGNORECASE)
    try:
        if re.search(r"[\x00-\x1f\x7f]|%(?![0-9a-fA-F]{2})", value):
            raise ValueError
        parts = urlsplit(value)
        if parts.scheme not in DEFAULT_PORTS or "#" in value or parts.path not in {"", "/"}:
            raise ValueError
        authority = parts.netloc.rsplit("@", 1)[-1]
        if authority.startswith("[") and not re.fullmatch(r"\[[^\]]+\](?::[0-9]+)?", authority):
            raise ValueError
        if authority.endswith(":"):
            raise ValueError
        host = _node_host(parts.hostname or "")
        if authority.startswith("[") and ":" not in host:
            raise ValueError
        port = parts.port if parts.port is not None else DEFAULT_PORTS[parts.scheme]
        if port == 0:
            raise ValueError
        pairs = parse_qsl(parts.query, keep_blank_values=True, strict_parsing=True, errors="strict")
        query = dict(pairs)
        if len(pairs) != len(query) or any(re.search(r"[\x00-\x1f\x7f]", val) for val in query.values()):
            raise ValueError
        username = query.pop("username", "")
        password = query.pop("password", "")
        if parts.username is not None:
            if any(name in {"username", "password"} for name, _ in pairs):
                raise ValueError
            username = unquote(parts.username, errors="strict")
            password = unquote(parts.password or "", errors="strict")
        if re.search(r"[\x00-\x1f\x7f]", username + password):
            raise ValueError
    except (ValueError, UnicodeError):
        raise ValueError("COLAB_PROXY_URL 无效，请检查节点地址、端口和凭据的 URL 编码") from None

    allowed = {"mtu"} if parts.scheme == "sstp" else {"transport", "realm"}
    if parts.scheme != "turn":
        allowed.update(("sni", "ca"))
    if query.keys() - allowed:
        raise ValueError("COLAB_PROXY_URL 包含不支持的参数")
    if query.get("transport", "tcp").lower() != "tcp":
        raise ValueError("TURN / TURNS 需要 RFC 6062 TCP 中继")
    if bool(username) != bool(password) or (parts.scheme == "sstp" and not username):
        raise ValueError("SSTP 需要用户名和密码，TURN / TURNS 凭据需同时填写或同时留空")
    if query.get("realm") and not username:
        raise ValueError("配置 TURN realm 时必须提供用户名和密码")
    mtu = query.get("mtu", "1400")
    if not re.fullmatch(r"[0-9]{3,4}", mtu) or not 576 <= int(mtu) <= 1400:
        raise ValueError("SSTP MTU 必须为 576–1400")
    try:
        server_name = _node_host(query.get("sni", host))
    except (ValueError, UnicodeError):
        raise ValueError("SNI 必须是有效的主机名或 IP 地址") from None
    return {
        "scheme": parts.scheme, "server": host, "server_port": port,
        "username": username, "password": password, "tls_server_name": server_name,
        "ca_file": query.get("ca", ""), "realm": query.get("realm", ""), "mtu": int(mtu),
    }


def _check_ready() -> bool:
    username = BRIDGE_USERNAME.encode("ascii")
    password = _bridge_password().encode("ascii")
    try:
        with socket.create_connection(("127.0.0.1", settings.colab_proxy_port), timeout=1) as sock:
            with sock.makefile("rb") as reader:
                sock.sendall(b"\x05\x01\x02")
                if reader.read(2) != b"\x05\x02":
                    return False
                sock.sendall(bytes((1, len(username))) + username + bytes((len(password),)) + password)
                return reader.read(2) == b"\x01\x00"
    except OSError:
        return False


def main() -> None:
    parser = argparse.ArgumentParser(description="Start the Colab TURN/SSTP gateway")
    parser.add_argument("--listen-host", choices=("127.0.0.1", "0.0.0.0"), default="127.0.0.1")
    parser.add_argument("--check-ready", action="store_true", help="verify local SOCKS5 authentication")
    parser.add_argument("--ready-file", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if not enabled():
        parser.error("请先设置 COLAB_PROXY_URL")
    try:
        if args.check_ready:
            raise SystemExit(0 if _check_ready() else 1)
        config = parse_node(settings.colab_proxy_url.get_secret_value())
        config.update(
            listen_host=args.listen_host, listen_port=settings.colab_proxy_port,
            listen_username=BRIDGE_USERNAME, listen_password=_bridge_password(),
        )
        if args.ready_file:
            config["ready_file"] = args.ready_file
    except ValueError as exc:
        parser.error(str(exc))

    local_binary = Path(__file__).resolve().parents[3] / "bin" / BRIDGE_BINARY
    binary = settings.colab_proxy_bridge_bin or shutil.which(BRIDGE_BINARY) or str(local_binary)
    bridge_env = {
        key: value for key, value in os.environ.items()
        if key.upper() not in {"COLAB_PROXY_URL", "ENCRYPTION_KEY"}
    }
    try:
        # The Go process gets the credentials through stdin and takes over this PID.
        with tempfile.TemporaryFile() as config_file:
            config_file.write(json.dumps(config).encode())
            config_file.seek(0)
            os.dup2(config_file.fileno(), 0, inheritable=True)
            os.execve(binary, [binary, "-config", "-"], bridge_env)
    except OSError:
        parser.error("无法启动 colab-proxy-bridge，请检查二进制位置和执行权限")


if __name__ == "__main__":
    main()
