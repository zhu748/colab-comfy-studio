"""API-owned, host-key-pinned SSH port forwards for Colab's runtime proxy."""

from __future__ import annotations

import asyncio
import json
import logging
import socket
import time
import warnings
from dataclasses import dataclass, replace
from urllib.parse import urlencode, urlsplit

import httpx
from websockets.asyncio.client import connect
from websockets.exceptions import InvalidStatus, ProxyError

from . import colab_proxy
from .native_connection import NativeProbe, NativeSshSessionRef, is_fizgig_lease, startup_deadline

with warnings.catch_warnings():
    warnings.filterwarnings("ignore", message=r"DSA is deprecated.*")
    import asyncssh

log = logging.getLogger(__name__)
wire_log = logging.getLogger(__name__ + ".wire")
wire_log.disabled = True
HOST_TYPES = {"ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521"}
PROXY_SUFFIXES = (".prod.r.colab.dev", ".colab.googleusercontent.com")
TRANSIENT = NativeProbe("retryable_error", "NATIVE_SSH_TRANSIENT", "Colab SSH 暂时无法连接", 503)
STALE = NativeProbe("terminal_error", "NATIVE_SSH_SESSION_CHANGED", "原生 SSH 会话已关闭或换代", 409)
MISSING = NativeProbe("terminal_error", "NATIVE_SSH_HOSTKEY_MISSING", "Colab 未返回 SSH 主机公钥", 503)
MISMATCH = NativeProbe("terminal_error", "NATIVE_SSH_HOSTKEY_MISMATCH", "Colab SSH 主机公钥校验失败", 503)
TIMEOUT = NativeProbe("terminal_error", "NATIVE_SSH_START_TIMEOUT", "原生 SSH 启动超时", 503)
READY_TERMINAL_RETRY_COOLDOWN_SECONDS = 45.0
READY_RETRYABLE_TERMINAL_CODES = frozenset({"NATIVE_SSH_UNSUPPORTED", "NATIVE_SSH_FORBIDDEN"})


def supported():
    try:
        asyncssh.generate_private_key("ssh-ed25519")
        return True
    except Exception:
        return False


def normalize_host_keys(keys):
    if not isinstance(keys, list) or not 1 <= len(keys) <= 4:
        raise ValueError("invalid SSH host key list")
    result = set()
    size = 0
    for value in keys:
        if not isinstance(value, str):
            raise ValueError("invalid SSH host key")
        size += len(value)
        fields = value.split()
        if size > 4096 or len(fields) != 2 or fields[0] not in HOST_TYPES:
            raise ValueError("invalid SSH host key")
        key = asyncssh.import_public_key(value)
        exported = key.export_public_key("openssh").decode("ascii").strip()
        if exported != value:
            raise ValueError("invalid SSH host key encoding")
        result.add(exported)
    return sorted(result)


def proxy_host(url):
    parsed = urlsplit(url)
    host = parsed.hostname or ""
    if (parsed.scheme != "https" or not host.endswith(PROXY_SUFFIXES) or parsed.port not in (None, 443)
            or parsed.username is not None or parsed.password is not None
            or parsed.path not in ("", "/") or parsed.query or parsed.fragment):
        raise ValueError("untrusted Colab proxy")
    return host


class NoRedirectConnect(connect):
    def process_redirect(self, exc):
        return exc


def session_snapshot(repo, ref):
    lease = repo.get("leases", ref.lease_id)
    if not lease:
        return None, None
    is_fizgig = is_fizgig_lease(lease)
    if not lease.get("native_comfy") and not is_fizgig:
        return None, None
    lease_ref = NativeSshSessionRef.from_lease(lease)
    if lease_ref is None or lease_ref.identity_tuple != ref.identity_tuple:
        return None, None
    owner = lease["owner_id"]
    instance = repo.get("instances", lease["instance_id"], owner) if lease.get("instance_id") else None
    instance = instance or {}
    transfer = instance.get("transfer_state") or {}
    if (lease.get("state") not in {"active", "idle"}
            or instance.get("state") in {"releasing", "deleting", "deleted", "quarantined"}
            or lease.get("force_stop") or instance.get("force_stop")
            or (instance.get("state") == "transferring" and transfer.get("from_pool") == "native")):
        return None, None
    if is_fizgig:
        if lease.get("fizgig_ready") or lease.get("native_ready"):
            return lease, None
        job = repo.get("jobs", ref.native_bootstrap_job_id, owner)
        if (not job or job.get("state") != "running" or job.get("cancel_requested")
                or job.get("lease_id") != ref.lease_id
                or not is_fizgig_lease(job)):
            return None, None
        return lease, startup_deadline(job, lease)
    if lease.get("native_ready"):
        return lease, None
    job = repo.get("jobs", ref.native_bootstrap_job_id, owner)
    if (not job or job.get("state") != "running" or job.get("cancel_requested")
            or job.get("lease_id") != ref.lease_id or lease.get("owner_job_id") != job.get("id")
            or not (job.get("snapshot") or {}).get("native_comfy")):
        return None, None
    return lease, startup_deadline(job, lease)


def _credentials(repo, lease, force_refresh):
    from .colab import GoogleColabProvider
    from .mcp import _make_colab_http_client

    with _make_colab_http_client(8) as client:
        provider = GoogleColabProvider(repo, lease["owner_id"], account_id=lease["account_id"], client=client)
        near_expiry = 0 < float(lease.get("proxy_token_expires_at") or 0) <= time.time() + 480
        url, token, patch = provider._resolve_proxy_credentials(lease, force_refresh=force_refresh or near_expiry)
    return url, token, float(patch.get("proxy_token_expires_at") or lease.get("proxy_token_expires_at") or 0)


@dataclass
class SshTunnelEntry:
    session_ref: NativeSshSessionRef
    owner_id: str
    account_id: str
    created_at: float
    token_expires_at: float
    ws: object
    conn: object
    listener: object
    pump_tasks: tuple[asyncio.Task, asyncio.Task]
    active_streams: int = 0

    @property
    def local_port(self):
        return self.listener.get_port()

    @property
    def healthy(self):
        return not self.conn.is_closed() and not any(task.done() for task in self.pump_tasks)


@dataclass
class SshTunnelAttemptState:
    task: asyncio.Task
    result: NativeProbe | None = None
    reported: bool = False
    completed_at: float | None = None


class ColabSshTunnelManager:
    def __init__(self, repo, *, credentials=_credentials, validate_proxy=proxy_host, ws_connect=NoRedirectConnect):
        self.repo = repo
        self.loop = asyncio.get_running_loop()
        self.credentials = credentials
        self.validate_proxy = validate_proxy
        self.ws_connect = ws_connect
        self.entries = {}
        self.attempts = {}
        self.closed = {}
        self.locks = tuple(asyncio.Lock() for _ in range(64))
        self.reconciliation = self.loop.create_task(self._reconcile())

    def _lock(self, ref):
        return self.locks[hash(ref.lease_id) % len(self.locks)]

    async def _snapshot(self, ref):
        return await asyncio.to_thread(session_snapshot, self.repo, ref)

    async def ensure_tunnel(self, ref, *, wait_timeout=6.0):
        async with self._lock(ref):
            lease, deadline = await self._snapshot(ref)
            if not lease:
                return STALE, None
            ref = NativeSshSessionRef.from_lease(lease) or ref
            if not (lease.get("native_ready") or lease.get("fizgig_ready")) and deadline is None:
                return NativeProbe("pending"), None
            if deadline is not None:
                wait_timeout = min(wait_timeout, deadline - time.time())
                if wait_timeout <= 0:
                    state = self.attempts.get(ref)
                    last = state.result.error_code if state and state.result else None
                    await self._close(ref)
                    return replace(TIMEOUT, last_error_code=last), None
            if ref in self.closed:
                return STALE, None
            entry = self.entries.get(ref)
            if entry and entry.healthy:
                return NativeProbe("ready"), entry
            for old in set(self.entries) | set(self.attempts):
                same_runtime = old.lease_id == ref.lease_id
                if old != ref and same_runtime:
                    await self._close(old)
            state = self.attempts.get(ref)
            retry_force_refresh = False
            if state and state.task.done() and state.result:
                if state.result.status == "terminal_error":
                    can_retry_ready = (
                        bool(lease.get("native_ready"))
                        and state.result.error_code in READY_RETRYABLE_TERMINAL_CODES
                        and state.completed_at is not None
                        and (time.monotonic() - state.completed_at) >= READY_TERMINAL_RETRY_COOLDOWN_SECONDS
                    )
                    if not can_retry_ready:
                        state.reported = True
                        return state.result, None
                    retry_force_refresh = True
                elif not state.reported:
                    state.reported = True
                    return state.result, None
            if not state or state.task.done():
                state = SshTunnelAttemptState(
                    self.loop.create_task(self._establish(ref, deadline, initial_force_refresh=retry_force_refresh))
                )
                self.attempts[ref] = state
        try:
            async with asyncio.timeout(wait_timeout):
                result, entry = await asyncio.shield(state.task)
                state.reported = True
        except TimeoutError:
            return NativeProbe("pending"), None
        except asyncio.CancelledError:
            if state.task.cancelled() and not asyncio.current_task().cancelling():
                return STALE, None
            raise
        return result, entry

    async def _establish(self, ref, deadline, *, initial_force_refresh: bool = False):
        result = TRANSIENT
        entry = None
        force_refresh = bool(initial_force_refresh)
        retried_auth = False
        budget = min(25, deadline - time.time()) if deadline is not None else 25
        try:
            async with asyncio.timeout(budget):
                existing = self.entries.get(ref)
                if existing:
                    await self._dispose(existing)
                    self.entries.pop(ref, None)
                for delay in (0, 0.8, 2):
                    if delay:
                        await asyncio.sleep(delay)
                    lease, _ = await self._snapshot(ref)
                    if not lease or ref in self.closed:
                        return STALE, None
                    result, entry = await self._connect(ref, lease, force_refresh=force_refresh)
                    state = self.attempts.get(ref)
                    if state and state.task is asyncio.current_task():
                        state.result = result
                    force_refresh = False
                    if entry:
                        async with self._lock(ref):
                            current, current_deadline = await self._snapshot(ref)
                            in_time = current_deadline is None or time.time() < current_deadline
                            if current and in_time and ref not in self.closed and entry.healthy:
                                self.entries[ref] = entry
                                ttl = max(0, int(entry.token_expires_at - time.time()))
                                log.info("Native SSH ready lease=%s generation=%d token_ttl_s=%d",
                                         ref.lease_id, ref.domain_generation, ttl)
                                return result, entry
                        result = STALE
                        return result, None
                    if result.status == "terminal_error":
                        break
                    if result.http_status == 401:
                        if retried_auth:
                            break
                        force_refresh = retried_auth = True
        except TimeoutError:
            pass
        except Exception as exc:
            log.warning("Native SSH connection failed (%s)", type(exc).__name__)
        finally:
            state = self.attempts.get(ref)
            if state and state.task is asyncio.current_task():
                state.result = result
                state.completed_at = time.monotonic()
            if entry and self.entries.get(ref) is not entry:
                await self._dispose(entry)
        return result, None

    async def _connect(self, ref, lease, *, force_refresh):
        from .mcp import _prefer_ipv4_direct

        keys = lease.get("ssh_host_pubkeys")
        if not keys:
            return MISSING, None
        try:
            known_hosts = asyncssh.import_known_hosts(
                "\n".join(f"colab-runtime {key}" for key in normalize_host_keys(keys))
            )
        except (ValueError, asyncssh.KeyImportError):
            return MISMATCH, None
        ws = conn = listener = None
        pumps = ()
        sock = None
        ready = False
        try:
            base, token, expires = await asyncio.to_thread(self.credentials, self.repo, lease, force_refresh)
            try:
                host = self.validate_proxy(base)
            except (ValueError, TypeError):
                return NativeProbe("terminal_error", "NATIVE_SSH_PROXY_UNTRUSTED", "Colab SSH 代理地址不受信任", 503), None
            key = asyncssh.generate_private_key("ssh-ed25519")
            query = urlencode([("colab-runtime-proxy-token", token),
                               ("colab-client-agent", "colab-cli"), ("colab-client-agent", "ssh-mode-proxy")])
            scheme = "ws" if base.startswith("http://") else "wss"
            ipv4 = {"family": socket.AF_INET} if _prefer_ipv4_direct() else {}
            ws = await self.ws_connect(
                f"{scheme}://{host}/colab/ssh?{query}",
                additional_headers={"X-Colab-Ssh-Pubkey": key.export_public_key().decode().strip(),
                                    "X-Colab-Client-Agent": "colab-cli"},
                open_timeout=10, close_timeout=1, compression=None, max_size=4 * 1024 * 1024,
                logger=wire_log, **ipv4, **colab_proxy.proxy_options(),
            )
            sock, bridge = socket.socketpair()
            bridge.setblocking(False)
            pumps = (self.loop.create_task(self._from_ws(ws, bridge)), self.loop.create_task(self._to_ws(ws, bridge)))
            for pump in pumps:
                pump.add_done_callback(lambda _, peer=bridge: peer.close())
            async with asyncio.timeout(8):
                conn = await asyncssh.connect(
                    "colab-runtime", sock=sock, username="root", client_keys=[key], known_hosts=known_hosts,
                    config=None, agent_path=None, keepalive_interval=20, keepalive_count_max=2,
                )
                target_port = int(
                    lease.get("remote_port")
                    or (8081 if is_fizgig_lease(lease) else (ref.remote_port or 8188))
                )
                listener = await conn.forward_local_port("127.0.0.1", 0, "127.0.0.1", target_port)
            entry = SshTunnelEntry(ref, lease["owner_id"], lease["account_id"], time.time(),
                                   expires, ws, conn, listener, pumps)
            ready = True
            return NativeProbe("ready"), entry
        except asyncssh.HostKeyNotVerifiable:
            return MISMATCH, None
        except InvalidStatus as exc:
            return self._http_failure(exc.response), None
        except (OSError, TimeoutError, ProxyError, asyncssh.Error):
            return TRANSIENT, None
        finally:
            if not ready:
                if sock is not None:
                    sock.close()
                await self._dispose_handles(ws, conn, listener, pumps)

    @staticmethod
    def _http_failure(response):
        code = response.status_code
        if code == 403:
            return NativeProbe("terminal_error", "NATIVE_SSH_FORBIDDEN", "Colab 拒绝 SSH 连接，请检查账号权限或切换 Cloudflare Tunnel", code)
        if code == 404:
            return NativeProbe("terminal_error", "NATIVE_SSH_UNSUPPORTED", "此 Colab 运行时未启用 SSH，可切换 Cloudflare Tunnel", code)
        if code == 401:
            return NativeProbe("retryable_error", "NATIVE_SSH_AUTH_REFRESH", "Colab SSH 凭据需要刷新", code)
        if code == 429:
            limit = None
            try:
                payload = json.loads(response.body)
                limit = payload.get("limit") if isinstance(payload, dict) else None
            except (ValueError, TypeError):
                pass
            suffix = f"（上限 {limit}）" if type(limit) is int and limit > 0 else ""
            return NativeProbe("retryable_error", "NATIVE_SSH_SESSION_LIMIT", "Colab SSH 已达到会话上限" + suffix, code)
        return TRANSIENT

    async def _from_ws(self, ws, bridge):
        async for packet in ws:
            if not isinstance(packet, bytes):
                break
            await self.loop.sock_sendall(bridge, packet)

    async def _to_ws(self, ws, bridge):
        while data := await self.loop.sock_recv(bridge, 65536):
            await ws.send(data)

    @staticmethod
    async def _dispose_handles(ws, conn, listener, pumps):
        if listener:
            listener.close()
        if conn:
            conn.abort()
        for task in pumps:
            task.cancel()
        waits = list(pumps)
        if ws:
            waits.append(ws.close())
        if conn:
            waits.append(conn.wait_closed())
        if listener:
            waits.append(listener.wait_closed())
        await asyncio.gather(*waits, return_exceptions=True)

    async def _dispose(self, entry):
        await self._dispose_handles(entry.ws, entry.conn, entry.listener, entry.pump_tasks)

    async def _close(self, ref):
        self.closed[ref] = time.monotonic() + 90
        attempt = self.attempts.pop(ref, None)
        if attempt and not attempt.task.done():
            attempt.task.cancel()
            await asyncio.gather(attempt.task, return_exceptions=True)
        entry = self.entries.pop(ref, None)
        if entry:
            await self._dispose(entry)

    async def close_lease(self, ref):
        async with self._lock(ref):
            lease, _ = await self._snapshot(ref)
            if lease:
                return False
            matching = [
                cand for cand in set(self.entries) | set(self.attempts)
                if cand.identity_tuple == ref.identity_tuple
            ]
            for cand in matching or [ref]:
                await self._close(cand)
            return True

    async def _reconcile(self):
        while True:
            await asyncio.sleep(20)
            now = time.monotonic()
            self.closed = {ref: until for ref, until in self.closed.items() if until > now}
            for ref in set(self.entries) | set(self.attempts):
                try:
                    if not await self.close_lease(ref):
                        await self._refresh_idle(ref)
                except Exception as exc:
                    log.warning("Native SSH reconciliation failed (%s)", type(exc).__name__)

    async def _refresh_idle(self, ref):
        entry = self.entries.get(ref)
        if not entry or not entry.healthy or not entry.token_expires_at or entry.token_expires_at > time.time() + 480:
            return
        from .native import active_writes

        async with self._lock(ref):
            lease, _ = await self._snapshot(ref)
            if not lease or entry.active_streams:
                return
            if is_fizgig_lease(lease) or ref.service_kind == "fizgig":
                # Dispatch by service_kind (Spec §6.2.2): NEVER probe ComfyUI /queue on Fizgig 8081.
                if not (lease.get("fizgig_ready") or lease.get("native_ready")) or lease.get("native_draining"):
                    return
                instance = (
                    await asyncio.to_thread(self.repo.get, "instances", lease["instance_id"], lease["owner_id"])
                    if lease.get("instance_id")
                    else None
                )
                if isinstance(instance, dict) and instance.get("training_active") is True:
                    return
                if hasattr(self.repo, "store"):
                    from .train_repository import TrainRepository

                    def _session_training_active() -> bool:
                        sess = TrainRepository(self.repo.store).get_active_fizgig_session(lease["owner_id"])
                        return bool(sess and (sess.get("training_active") is True or sess.get("state") == "training"))

                    if await asyncio.to_thread(_session_training_active):
                        return
                lease, _ = await self._snapshot(ref)
                if lease and not entry.active_streams:
                    await self._dispose(entry)
                    self.entries.pop(ref, None)
                    log.info("Native SSH rotated idle fizgig lease=%s generation=%d", ref.lease_id, ref.domain_generation)
                return

            if not lease.get("native_ready") or active_writes(lease, time.time()):
                return
            try:
                async with httpx.AsyncClient(trust_env=False, timeout=3) as client:
                    base = f"http://127.0.0.1:{entry.local_port}"
                    response, remote = await asyncio.gather(client.get(base + "/queue"), client.get(base + "/studio_native/state"))
                    response.raise_for_status()
                    remote.raise_for_status()
                    queue, state = response.json(), remote.json()
                    if (queue.get("queue_running") != [] or queue.get("queue_pending") != []
                            or state.get("lease_id") != ref.lease_id or state.get("busy") is not False):
                        return
            except (httpx.HTTPError, ValueError, AttributeError):
                return
            lease, _ = await self._snapshot(ref)
            if lease and not entry.active_streams and not active_writes(lease, time.time()):
                await self._dispose(entry)
                self.entries.pop(ref, None)
                log.info("Native SSH rotated idle lease=%s generation=%d", ref.lease_id, ref.domain_generation)

    async def shutdown(self):
        self.reconciliation.cancel()
        await asyncio.gather(self.reconciliation, return_exceptions=True)
        for ref in set(self.entries) | set(self.attempts):
            async with self._lock(ref):
                await self._close(ref)


# The API's synchronous handlers may use this manager through the main loop
# when the operator explicitly disables the independent relay.
api_manager: ColabSshTunnelManager | None = None
