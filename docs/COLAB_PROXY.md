# Google Colab 出站代理

在 Studio 部署目录的 `.env` 中设置一条 `COLAB_PROXY_URL`。Studio 后端通过同一个网关访问 Colab 的 HTTPS API、Jupyter WebSocket、Native SSH、Google OAuth 和 Drive API。浏览器里的 Google 登录以及 Colab 虚拟机内的模型下载使用各自的网络。变量留空时，Studio 沿用已有的连接方式，包括标准代理环境变量。

| 协议 | 示例 | 服务端要求 |
| --- | --- | --- |
| TURN | `turn://user:password@relay.example.com:3478?transport=tcp` | RFC 6062 TCP allocation。支持匿名分配的服务可省略账号密码。 |
| TURNS | `turns://user:password@relay.example.com:5349` | RFC 6062 TCP allocation，通过 TLS 连接。 |
| SSTP | `sstp://user:password@vpn.example.com:443?mtu=1400` | MS-CHAPv2 用户名密码认证和 IPv4。 |

端口可以省略，默认分别为 3478、5349 和 443。IPv6 节点地址用方括号包围。用户名或密码里的 `@`、`:`、`#`、`$` 等保留字符需要做 URL 百分号编码。TURN / TURNS 也接受 `turn:host:port?transport=tcp&username=user&password=pass` 这种 URI。填写凭据后，网关会在启动时验证认证和 TCP 分配。可用 `realm` 校验服务器声明的认证域。使用匿名分配时，同时留空用户名、密码和 `realm`。

TURNS 和 SSTP 会验证服务器证书。证书名称与节点地址不同可用 `sni` 指定。私有 CA 可用 `ca` 指定 PEM 文件的路径，路径必须在网关进程内可读。Docker 部署可把 PEM 放到项目的 `secrets/` 目录，并使用 `?ca=/run/studio-secrets/vpn-ca.pem`。SSTP 的 `ca` 在 Linux 上通过 `SSL_CERT_FILE` 加载。目标域名由网关使用本机 DNS 解析，SSTP 目标使用 IPv4。

## Docker Compose

使用 Docker Compose 2.20 或更新版本和包含 `colab-proxy` 服务的 `docker-compose.example.yml`。已有部署将示例中的 `colab-proxy` 服务及其环境变量配置合并到现有 Compose 文件。网关和 Studio 服务使用同一份 `ENCRYPTION_KEY` 和 `COLAB_PROXY_PORT`，Compose 会优先读取启动命令环境中的同名变量。下列配置以 TURNS 为例，替换为自己的节点地址，并保留部署已有的 `ENCRYPTION_KEY`。

```dotenv
STUDIO_IMAGE=colab-gpu-studio:local
COLAB_PROXY_URL=turns://user:password@relay.example.com:5349
```

```bash
docker compose -f docker-compose.example.yml --profile colab-proxy up -d --build
docker compose -f docker-compose.example.yml ps colab-proxy
docker compose -f docker-compose.example.yml logs colab-proxy
```

启用该 profile 后，API 启动时等待网关的 SOCKS5 握手和认证健康检查。可用 Studio 的 Colab 授权向导或监控页的 GPU 检查验证 Google 端到端连接。代理只监听 Compose 网络，认证使用由 Studio 的 `ENCRYPTION_KEY` 派生的凭据。SSTP 会话结束后，网关关闭现有连接并退出，由 Compose 重启。连接失败时在 `colab-proxy` 日志中查看错误码。启用代理后，请求失败会返回连接错误。

## Linux 本机部署

使用 Go 1.27.4 或兼容的更新版本，在仓库根目录编译网关。

```bash
mkdir -p bin
go -C proxybridge build -trimpath -o ../bin/colab-proxy-bridge .
```

更新 Python 依赖并填写 `.env` 中的 `COLAB_PROXY_URL`。启动 `python -m app.launcher` 时，启动器先拉起监听 `127.0.0.1:18790` 的网关，等 SOCKS5 认证通过后再启动 API 和 worker。如果自行启动 API 和 worker，在同一台机器上额外运行 `PYTHONPATH=api python -m app.gpu.colab_proxy`，也可加 `--check-ready` 检查已运行的网关。端口由 `COLAB_PROXY_PORT` 指定，二进制位置可用 `COLAB_PROXY_BRIDGE_BIN` 覆盖。

## 来源

`proxybridge/` 的协议实现来自 [vertex2openai 的 `2d2f86a` 提交](https://github.com/zhu748/vertex2openai/tree/2d2f86ab2ca4f7daba1df16d4ae46814fbf65848/proxybridge)。本项目增加了 SOCKS5 用户名密码认证和通过标准输入接收配置的方式。上游 MIT 许可和 Go 依赖的许可附在目录内，也随 Docker 镜像分发。
