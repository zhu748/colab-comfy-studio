import io
from unittest.mock import MagicMock, call
from urllib.parse import urlsplit

import pytest
from app.gpu import colab_proxy, mcp
from pydantic import SecretStr


@pytest.mark.parametrize(("node", "scheme", "port"), [
    ("turn:relay.example?transport=tcp", "turn", 3478),
    ("turns://user:pass%40word@relay.example", "turns", 5349),
    ("turns:[2001:db8::1]?username=user&password=pass%40word", "turns", 5349),
    ("sstp://user:pass%40word@vpn.example?mtu=1380", "sstp", 443),
])
def test_node_uri_formats(node, scheme, port):
    parsed = colab_proxy.parse_node(node)
    assert parsed["scheme"] == scheme
    assert parsed["server_port"] == port
    assert parsed["password"] == ("" if scheme == "turn" else "pass@word")
    assert parsed["mtu"] == (1380 if scheme == "sstp" else 1400)


@pytest.mark.parametrize("node", [
    "turn://user:test-password@relay.example?transport=udp",
    "turns://user:test-password@relay.example?realm=first&realm=second",
    "sstp://user:test-password@vpn.example:0",
    "sstp://user:test-password@vpn.example?mtu=1500",
    "sstp://vpn.example",
    "turn://relay.example?realm=requires-auth",
    "turns://user:test-password@[2001:db8::1]suffix",
    "turns://user:test-password@relay..example",
    "turns://user:test-password@relay.example:",
    "turns://user:test-password@relay.example?sni=bad_name",
    "turns://user:test-password@relay.example#",
])
def test_invalid_node_does_not_echo_credentials(node):
    with pytest.raises(ValueError) as exc:
        colab_proxy.parse_node(node)
    assert "test-password" not in str(exc.value)


def test_colab_http_and_websocket_use_configured_gateway(monkeypatch):
    cfg = colab_proxy.settings
    monkeypatch.setattr(cfg, "environment", "production")
    monkeypatch.setattr(cfg, "colab_proxy_url", SecretStr("sstp://user:node-password@vpn.example"))
    monkeypatch.setattr(cfg, "encryption_key", "fixture-key")
    monkeypatch.setattr(cfg, "colab_proxy_host", "colab-proxy")
    monkeypatch.setattr(cfg, "colab_proxy_port", 18790)
    monkeypatch.delenv("STUDIO_OFFLINE_TEST", raising=False)
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.example:3128")

    options = colab_proxy.proxy_options()
    gateway = urlsplit(options["proxy"])
    assert (gateway.scheme, gateway.hostname, gateway.port) == ("socks5h", "colab-proxy", 18790)
    assert gateway.username == "studio"
    assert gateway.password and gateway.password != "node-password"

    monkeypatch.setattr(mcp.httpx, "Client", lambda **kwargs: kwargs)
    assert mcp._make_colab_http_client(5)["proxy"] == options["proxy"]
    assert mcp._connect_ipv4_socket("wss://example.com", 5) is None

    monkeypatch.setenv("STUDIO_OFFLINE_TEST", "1")
    assert colab_proxy.proxy_options() == {}


@pytest.mark.parametrize(("status", "ready"), [(b"\x01\x00", True), (b"\x01\x01", False)])
def test_gateway_readiness_checks_authentication(monkeypatch, status, ready):
    monkeypatch.setattr(colab_proxy.settings, "encryption_key", "fixture-key")
    client = MagicMock()
    client.__enter__.return_value = client
    client.makefile.return_value = io.BytesIO(b"\x05\x02" + status)
    connect = MagicMock(return_value=client)
    monkeypatch.setattr(colab_proxy.socket, "create_connection", connect)

    assert colab_proxy._check_ready() is ready
    connect.assert_called_once_with(("127.0.0.1", colab_proxy.settings.colab_proxy_port), timeout=1)
    password = colab_proxy._bridge_password().encode()
    assert client.sendall.call_args_list == [call(b"\x05\x01\x02"), call(b"\x01\x06studio\x40" + password)]
