**简体中文** | [English](README.en.md)

# Colab GPU Studio

Colab GPU Studio 是一个基于 **原生 ComfyUI 统一架构（v2）** 的自托管 Google Colab 算力与 AI 创作工作台。Web 控制面、模型入库、任务队列、CU 账本与实例回收运行在你自己的本机或 VPS 上，真实图像/视频推理、原生节点画布与图片反推由 Google Colab GPU 按需执行，产出与工作流直接持久化至你自己的 Google Drive。

新部署默认关闭真实 GPU（`GPU_REAL_ENABLED=0`）。接入 Google 账号并开启 `GPU_REAL_ENABLED=1` 后，即可按需申请 Colab GPU，在同一套原生 ComfyUI 运行时上完成 **「快捷创作表单 / 官方节点画布 / 原生中继 API（SillyTavern 等）/ Agent CLI & MCP」** 全链路出图，并依托权威 CU 账本、两道真熔断与 L0–L3 保活恢复稳定控费。

[核心特性](#核心特性) · [系统架构](#系统架构) · [快速开始](#快速开始) · [接入真实 Colab GPU](#接入真实-colab-gpu) · [原生 ComfyUI 与模型库](#原生-comfyui-与模型库) · [API 与 Agent 接入](#api-与-agent-接入) · [运维与配置](#运维与配置) · [开发与验证](#开发与验证) · [文档索引](#文档索引)

| 手机创作页 | 桌面创作页 |
| --- | --- |
| <img src="docs/screenshots/mobile-create.png" width="240" alt="手机上的创作页面"> | <img src="docs/screenshots/desktop-create.jpg" width="640" alt="桌面上的创作页面"> |

> 支持桌面宽屏 / 移动端触控响应式布局、PWA 安装与深色 / 浅色 / 跟随系统三档主题切换，顶栏常驻实时 GPU 状态浮窗（展示多实例状态与最近运行工作流归因）。

> **⚠️ 从 v1（v0.4.x 及以前）升级提示**：v2 已全面统一至原生 ComfyUI 架构，移除了旧版托管创作模式、创作 API、多项目管理与「Studio 作品」页签。升级前请先在旧版导出需保留的历史本地作品，并参考 [v1 → v2 升级与数据迁移指南](docs/MIGRATION_V2.md) 完成数据库迁移（Alembic `0015_v2_cleanup`）。

---

## 核心特性

### 1. 原生快捷创作工作台、内置预设与五大提示词工具

- **原生工作流自动解析表单（`创作`）**：直接读取 Google Drive 原生 ComfyUI 工作流，自动提取正负提示词、画面尺寸与比例、多阶段采样器、Shift / CLIP Skip、Seed、参考图（`LoadImage`）与源视频（`LoadVideo`）上传、**交互式局部重绘蒙版涂鸦编辑器**、**MOSS 坐标排版可视化编排与参考图对照**、**MiniMax H3 1–9 张多关键帧/多参考图、尾段惯性续写、`17k+5`/32px 约束对齐与 H.264 CRF 画质控制**、LoRA 强度、一键生图前高清放大开关、JSON 提示词检测及自定义钉选节点输入，直连在线原生实例实时出图/出片。
- **15 套零插件内置原生预设（核心 8 套 + 进阶 7 套）**：100% 基于 ComfyUI v0.46+ 官方核心节点、使用公开 Hugging Face 权重，涵盖 **Anima Base、Illustrious / SDXL（文生图 / 图生图 / 局部重绘）、MOSS-Image SFT（文生图 / 局部重绘 / AI 精修）、Krea-2 + MOSS 双采、MiniMax H3（多关键帧首尾帧 / 视频尾段惯性续写 / 1–9 多参考图 8 步与 20 步有声视频）、极速像素超分与 SeedVR2 单图/视频扩散修复**，一键导入即用，无需审核或冒烟流程。[内置原生预设说明](docs/BUILTIN_WORKFLOWS.md)
- **五大创作提示词工具与预设体系**：
  - **内置 LLM 提示词助手**：接入任意 OpenAI 兼容大模型 API（支持流式输出、自定义扩写/润色/视觉反推预设、工作流上下文备注与 SSRF 外发护栏）；[LLM 助手设计](docs/specs/BUILTIN_LLM_PROMPT_ASSISTANT.md)
  - **多引擎图片提示词反推**：支持免 GPU 的 **HF Space WD14**、**LLM Vision API** 与自部署 **Colab 引擎**（WD14 v3 / JoyCaption Beta One / Qwen-VL，支持自然语言 + Danbooru 双模式联动、实时阶段耗时与 WD14 置信度零算力微调；原图用完即物理销毁）；[反推设计](docs/specs/IMAGE_PROMPT_REVERSE.md) · [体验增强](docs/specs/IMAGE_REVERSE_UX_ENHANCEMENT.md)
  - **提示词库与 Wildcards**：支持分类收藏、自定义卡片封面与动态随机展开；
  - **Danbooru 全量中英双语标签胶囊编辑器**：支持自动补全、权重调节、单标签静音/删除与一键整理；
  - **PoseWear 词库** + **按工作流维度固定提示词 & 参数预设**。

### 2. 可视化工作流管理与原生作品库（Drive 统一存储）

- **原生工作流管理器（`资产 → 工作流`）**：在线/离线导入 ComfyUI 工作流 JSON、带元数据 PNG 图片、远程 URL 与内置预设；提供紧凑卡片墙、架构分类、带分页检索的原生作品封面选择器、节点图预览、模型依赖盘点、API 快照绑定与 **SillyTavern 模板一键导出**；后端在 SQLite 持久化索引摘要与按修改时间增量解析缓存，配合前端 SWR 实现切页秒开。
- **原生作品库（`作品`）、CloudFlare-ImgBed 与 Drive 存储治理**：直接管理 Google Drive `native-comfy/output` 产出（不额外占用 VPS 磁盘），支持增量 Drive 同步与 SQLite 持久化作品索引、来源工作流与多选入口筛选（快捷创作 / 画布 / 中继 API）、流式 PNG 元数据归因回填、自动封面指派、收藏、反推、提取 PNG 工作流、批量 ZIP 下载、去元数据隐私下载、全屏缩放预览、**CloudFlare-ImgBed** 一键/批量上传与 **图床托管释放 / 幂等拉回 Drive**；内置 **Google Drive 存储空间治理中心**（配额全景、预演锁单清理、回收站归属核验与杂项回收）及 **本地存储治理** 面板。[Drive 存储治理设计](docs/specs/GOOGLE_DRIVE_STORAGE_GOVERNANCE.md)

### 3. 原生 ComfyUI、离线工作区与冷启动加速

- **官方节点编辑器透明代理（`原生 ComfyUI`）**：通过独立 HTTPS 域名透明代理 Colab 上的官方 ComfyUI（内置 `--enable-manager` 与完整 HTTP/WebSocket），采用 Studio 鉴权；全新部署默认使用 **Native SSH**（无需配置 Cloudflare 即可免开机预检直连），同时完整保留 **Cloudflare Tunnel + Access** 兼容模式。[原生 ComfyUI 部署与接入](docs/NATIVE_COMFYUI.md)
- **离线工作区管理（免开 GPU）**：实例未启动时即可在网页分析跨工作流插件依赖图、联动清理独占插件、离线停用重型插件跳过冷启动加载、回滚最近 20 版自定义节点快照、查看插件 `import` 耗时遥测，并回收 `env-cache` 与孤立归档对象。[离线工作区管理设计](docs/specs/NATIVE_COMFYUI_WORKSPACE_MANAGER.md)
- **双模型存储、显存治理与 6 路并发下载**：默认采用 **本地模式**——权重通过 **6 路并发 HTTP Range 206 分段下载（`range6`）**直写 **Colab 实例本地 SSD** 并支持自动 LRU 空间清理，也可切换 **Drive 挂载模式（rclone VFS）**；支持同实例原地 **「重启原生 ComfyUI」** 刷新模型索引、实时 VRAM/RAM 观测、一键 `/free` 释放显存与 API 切换工作流自动清显存。
- **自定义节点持久化与多阶段冷启动优化**：第三方插件以不可变校验归档持久化至 Drive 并自动恢复依赖；内置并行系统/插件恢复、二进制跳过快速扫描、`uv` 依赖合并与 `.dist-info` 精确增量 `env-cache` 等多阶段加速（均可按环境变量单项开关）。[自定义节点持久化](docs/CUSTOM_NODES_PERSISTENCE.md) · [启动优化 V1](docs/specs/NATIVE_COMFYUI_STARTUP_OPTIMIZATION.md) · [启动优化 V2](docs/specs/NATIVE_COMFYUI_STARTUP_OPTIMIZATION_V2.md)

### 4. 统一模型库（零宿主机磁盘流式直传 & 云端加速）

- **零宿主机磁盘流式入库 + Colab CPU 云端下载**：独立的 CPU-only `model-worker` 支持解析 Hugging Face（Model/Dataset/Space）、Civitai（含 `civitai.red`）与 HTTPS 直链；安全权重（`.safetensors`/`.gguf`/`.onnx`）默认以 **16 MiB 分块流式校验直传 Google Drive（零宿主机磁盘占用）**，也可在网页开启 **可选 Colab CPU 云端下载**（免 GPU 利用云端带宽直写 Drive）或浏览器分块直传。
- **热配置下载源优先级与扩展生态**：可在「设置 → 算力与调度」随时热切换 **云盘优先（`drive_first`）** 或 **外链优先（`external_first`）**（对在线原生会话实时生效）；支持工作流依赖静态盘点、精准/疑似同款去重、Impact-Subpack Ultralytics（`bbox`/`segm`）、SeedVR2 专用模型及全量 `drive.file` 空间占用明细。[统一模型库指南](docs/MODEL_LIBRARY.md)

### 5. 多账号治理、权威 CU 账本、两道熔断与自动恢复

- **算力与存储解耦 + 凭据健康治理**：网页内置 **Colab CLI 授权向导**（支持纯自用与第三方交付 CU，零命令行折腾、最小必要权限）与独立 **Google Drive Web OAuth**（仅 `drive.file` 权限，多算力号共用同一模型库与作品盘）；精准区分配置错误与令牌失效，自动摘流故障号并支持归档折叠与一键换号迁移。[OAuth 配置指南](docs/OAUTH_SETUP.md) · [凭据健康治理与换号](docs/specs/CREDENTIAL_LIFECYCLE_AND_ACCOUNT_FAILOVER.md)
- **多账号选号与自动排队抢卡**：支持智能调度 / 轮询 / 余额最多 / 空闲优先四种选号策略、可配置 GPU 档位顺序表（`T4` → `T4 HighMem` → `L4` → `A100` → `G4` → `H100`，支持上游新卡探测）及自动排队重试抢卡。
- **权威 CU 账本、动态费率与两道真熔断**：以 Google 账号实时余额流水为权威基准，按本地自然日（默认 `Asia/Shanghai`）统计今日与历史扣费，自动从历史结算账单计算动态 GPU 小时费率，提供每日 CU + 出图双轴趋势图、按账号/GPU 多维下钻及 Telegram Bot **P0 / P1 / P2** 分级告警；网页直配极简两道真熔断——**今日总上限（温和熔断排空）**与**余额底线（强制熔断止损）**。[CU 账本与两道熔断](docs/CU_ACCOUNTING_AND_FUSES.md)
- **L0–L3 主动保活与跨机恢复**：默认开启零额外算力成本的 **L0 TFE 保活** 与 **L1/L2 同机链路/挂载/ComfyUI 自愈**；按需设置 `GPU_AUTO_RECOVERY_ENABLED=1` 可启用 **L3 跨机自动重建**（严格遵守原账号、原规格与 CU 熔断边界）。[主动保活与自动恢复设计](docs/specs/GPU_AUTO_RECOVERY.md)

### 6. Colab LoRA 炼丹工作台与原生 Fizgig 修丹（默认隐藏进阶功能）

- **数据集与多引擎批量打标（`#/train/datasets`）**：支持本地多图上传（EXIF 矫正、透明底色合成、去重与 PNG 提示词继承）、作品库同/跨号流式导入、大 ZIP 分片可恢复异步导入、标准同目录 ZIP + `dataset.toml` 导出，以及免 GPU（HF Space WD14 / LLM Vision）与 Colab 批量打标（CPU WD14 v3 / T4 Qwen3-VL / `anima-dual` 规范拼接、增量落库与乐观锁冲突解决）。
- **三层配方轻炼丹（`#/train/runs`）**：基于锁定提交的 **`shootthesound/Fizgig`（v9.9.5）**，内置 **Anima、Krea-2 RAW、MOSS-Image Base** 共 **6 套角色/画风配方**，默认 `external_first` 并发直拉非蒸馏底模（零 Drive 配额占用，亦可一键外链绑定/缓存至 Drive）；支持 `POOL_TRAINING` 独立单槽隔离、开机向上升配与 `auto` 精度/block-swap 动态重算、8 阶段进度与 Loss 曲线/样图矩阵挑丹、两段式仅复制入库模型库并一键跳转快捷创作试用。
- **断点续训与同机热切原生 Fizgig（`#/train/fizgig`）**：支持代际 `state/` 核验与 `--resume` 无缝续训（可零等待热复用同规格保留/空闲实例）；支持轻炼丹与原生 Fizgig WebUI（Heatmaps / Repair Studio 逐块修丹）同机双向热切、模型库 LoRA 一键「送入 Repair Studio」及 Sidecar 自动断点续传回盘；原生 Fizgig 强制仅走 Native SSH 与免密代理，单次负载增量 CU 记账并接入两道真熔断。默认在「设置 → 常规」隐藏入口，按需开启。[LoRA 炼丹工作台指南](docs/LORA_TRAINING.md)

---

## 系统架构

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/architecture-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/images/architecture-light.png">
  <img alt="Colab GPU Studio 系统架构图" src="docs/images/architecture-light.png">
</picture>

Docker Compose 默认由 4 个职责分离的容器协作（共享 `studio-data` 数据卷与同一份 `.env`）：

| 服务 | 职责 |
| --- | --- |
| `api` | 提供 React 19 前端静态资源、Studio 控制面、原生 ComfyUI HTTP & WebSocket 网关、原生 Fizgig HTTP/SSE 免密网关、Native SSH 隧道持有者与内部中继 |
| `worker` | 消费原生 ComfyUI 启动、图片反推、Colab CPU 传输、数据集大 ZIP 异步解包、批量打标及 LoRA 轻炼丹 / 原生 Fizgig 调度任务，管理 Colab 运行时引导与生命周期 |
| `model-worker` | 独立执行模型权重 16 MiB 流式校验直传 Google Drive 与完整性检查（不占 GPU、不占宿主机磁盘） |
| `watchdog` | 定期巡检 L0 保活心跳、空闲超时、硬时限排空、炼丹优雅收口与大 ZIP 租约回收、CU 余额采样、两道熔断回收与 L3 自动恢复 |

---

## 快速开始

### 方式一：拉取 GHCR 云端镜像部署（推荐，免本机编译）

需要 Git、Docker、Docker Compose 与 `uv`。GHCR 预构建镜像原生支持 **`linux/amd64`** 与 **`linux/arm64`** 双架构：

```bash
git clone https://github.com/Naoya666/colab-comfy-studio.git
cd colab-comfy-studio
uv run python scripts/init_env.py --site-url http://127.0.0.1:8788
cp docker-compose.example.yml docker-compose.yml
docker compose pull
docker compose up -d --no-build
```

- **镜像标签说明**：`docker-compose.example.yml` 未指定 `STUDIO_IMAGE` 时默认固定到发布标签，避免意外跟随 `:latest` 滚动。如需锁定到特定提交或跟随开发分支，可在 `.env` 中显式设置 `STUDIO_IMAGE=ghcr.io/naoya666/colab-comfy-studio:sha-<7位SHA>` 或 `:latest`。
- **GHCR 拉取鉴权**：若包为私有状态，请先使用含 `read:packages` 权限的 PAT 登录：`echo <GITHUB_PAT> | docker login ghcr.io -u <GitHub用户名> --password-stdin`。

启动后访问 `http://127.0.0.1:8788`，使用 `.env` 中的 `STUDIO_PASSWORD` 登录。

> **部署到 VPS 时的关键提示**：
> - 将 `--site-url` 设为实际公网 HTTPS 地址（如 `https://studio.example.com`），通过 Nginx / Caddy 反向代理本地监听的 `127.0.0.1:8788`。
> - 数据库与本地数据保存在 `studio-data` 卷；备份或迁移前务必同时保管 `.env`（含加密 OAuth 令牌与隧道凭据的 `ENCRYPTION_KEY`，切勿丢失或提交 Git）。

**可选 Authentik / OIDC 单点登录**：创建 Confidential OAuth2/OIDC Provider（选用 RS256 等非对称签名密钥），回调 URI 设为 `${SITE_URL}/api/auth/oidc/callback`，Back-channel Logout 设为 `${SITE_URL}/api/auth/oidc/backchannel-logout`，并按 [`.env.example`](.env.example) 填写 `OIDC_*` 与 `OIDC_ALLOWED_GROUPS` / `OIDC_ALLOWED_SUBS` 白名单。建议先保留密码登录验证通过后再开启 `OIDC_DISABLE_PASSWORD_LOGIN=1`。

### 方式二：从源码本地构建 Docker 镜像

```bash
docker compose up -d --build
# 或直接运行构建与健康检查脚本
./scripts/deploy.sh
```

### 方式三：本机一体化启动 / Android Termux

单机直接拉起 `api`、`worker` 与 `watchdog`（首次运行自动生成 `.env`；如需独立模型入库进程可另起 `model-worker`）：

```bash
uv sync
npm --prefix web ci
npm --prefix web run build
PYTHONPATH=api uv run python -m app.launcher --host 127.0.0.1 --port 8788
```

Android Termux 一键安装与启动：

```bash
bash scripts/termux_setup.sh
```

### 方式四：离线 Mock 演示（零云端依赖）

使用隔离临时数据库与本地 Mock，不发起任何 Google / 外网调用：

```bash
uv sync
npm --prefix web ci
npm --prefix web run build
uv run python scripts/offline_server.py --port 18788
```

打开 `http://127.0.0.1:18788`，使用演示密码 `mock-local-only` 登录。

---

## 接入真实 Colab GPU

1. **连接 Google Colab 算力（推荐网页内置 Colab CLI 授权）**：
   - 登录 Studio → **「设置 → 账号与授权」** → 新增账号 → 点击 **「Colab CLI 授权（推荐）」**；
   - 支持**纯自用**（新窗口打开完成授权后粘贴 `4/0A...` 授权码）与**第三方 / 异地交付 CU**（复制授权链接发给对方，收回授权码粘贴即可，会话持久化 30 分钟）；
   - 无需宿主机安装命令行工具，仅申请 Colab 最小权限，自动加密入库并探测余额与可用 GPU；也支持导入现成 CLI 凭据 JSON 或使用实验性 Web OAuth。
2. **配置 Google Drive 授权（模型库、工作流与原生作品库必需）**：
   - 在 Google Cloud 创建 **Web 应用** OAuth 客户端（仅启用 **Google Drive API**，申请 `drive.file` 最小权限），在「设置 → 账号与授权 → Google Web OAuth 应用配置」导入 JSON 并为主账号完成 Drive 授权；
   - 其余算力号在卡片的「Drive 存储来源」选择复用该 Drive 主账号，更换算力号永不丢失模型库、工作流与自定义节点。[完整授权指南](docs/OAUTH_SETUP.md)
3. **开启真实 GPU**：编辑 `.env`，设置 `GPU_REAL_ENABLED=1`、`GPU_STORAGE=drive`（及按需确认 `STUDIO_TIMEZONE=Asia/Shanghai`），执行 `docker compose up -d` 生效。
4. **配置熔断与导入预设**：在 **「监控 → 保护费率」** 设置今日总上限与余额底线；在 **「资产 → 工作流」** 一键导入内置预设工作流或上传本地 JSON / PNG；随后在 **「原生 ComfyUI」** 启动 GPU，即可在 **「创作」** 快捷表单或官方画布中直接出图。

> GPU 实际可用规格受 Google Colab 当时容量影响，界面费率仅作参考，实际扣费以 Google Colab 官方余额与账单为准。解绑或删除 Colab CLI 账号时默认仅移除本站本地凭据，不向 Google 远端吊销令牌。

---

## 原生 ComfyUI 与模型库

- **连接配置与免开机预检**：全新部署默认 **Native SSH**，无需 Cloudflare 即可直接使用快捷创作与原生中继 API；配置独立 HTTPS 域名 `NATIVE_COMFY_URL` 后可在浏览器打开官方节点编辑器。[原生 ComfyUI 指南](docs/NATIVE_COMFYUI.md) · [Nginx 反代示例](docs/deploy/native-comfy.nginx.conf.example)
- **模型存储与高速拉取**：默认使用 **本地模式（Colab SSD + 6 路并发 Range 206 分段下载 + 自动 LRU 空间回收）**，也支持 **Drive 挂载模式（rclone VFS）**；下载源优先级可在「设置 → 算力与调度」随时在 **云盘优先 / 外链优先** 间热切换。
- **零磁盘入库与同机重启**：通过独立 `model-worker` 16 MiB 流式校验直传 Drive 或可选 Colab CPU 云端下载免 GPU 入库；新模型入库后在原生页点击「重启原生 ComfyUI」即可在不释放 GPU 的前提下刷新模型索引。[统一模型库指南](docs/MODEL_LIBRARY.md) · [原生重启设计](docs/specs/NATIVE_COMFYUI_RESTART.md)

---

## API 与 Agent 接入

对外 **原生 ComfyUI 中继 API** 支持 **三档鉴权并存**（强鉴权 Bearer Key / 弱鉴权 URL 路径短码 / 免鉴权本机或受信内网）与 **同端口子路径 / 独立域名 / 独立监听端口（1024–65535）** 接入，SillyTavern、柏宝绘等插件可直接填入短码 URL 免中继直连。

| 接口 / 工具 | 核心能力 | 鉴权与接入方式 | 文档与示例 |
| --- | --- | --- | --- |
| **Studio HTTP API** | 管理原生会话/工作流/快捷创作/原生作品库/模型库/图片反推/内置 LLM 助手/多账号与 CU 账本 | `Authorization: Bearer <STUDIO_API_TOKEN>` 或登录会话 Token | [API 调用文档](docs/API调用文档.md) |
| **原生 ComfyUI 中继 API** | 直连原生 ComfyUI 完整推理链路（`/prompt`、`/history`、`/view`、`/upload/image`、`/ws`），硬性隔离节点管理接口，支持工作流白名单与酒馆模板一键导出 | 强 Key / 短码 `<SITE_URL>/comfy/n/<短码>` / 本机免密 | [专用 API 接入](docs/NATIVE_COMFYUI.md#专用-api-接入) · [SillyTavern 配置](docs/NATIVE_COMFYUI.md#sillytavern) · [Nginx 中继示例](docs/deploy/sillytavern-comfy.nginx.conf.example) |
| **Agent CLI & MCP (`ccs` / `ccs-mcp`)** | 独立轻量客户端包 `colab-studio-client`（无需克隆全仓、无需 SSH）：模型盘点去重与入库、原生启停/预热/跑图/排障、酒馆模板实测、画廊检索与图片反推 | `STUDIO_BASE_URL` + `STUDIO_API_TOKEN`（支持 `ccs config set`） | [独立客户端包](packages/studio-client/README.md) · [Agent CLI 指南](docs/AGENT_CLI.md) · [Agent MCP 指南](docs/AGENT_MCP.md) · [工作流上新 Skill](.agents/skills/studio-workflow-onboarding/SKILL.md) · [生图 Skill](.agents/skills/studio-generate/SKILL.md) |

---

## 运维与配置

### 常用环境变量

完整说明见 [`.env.example`](.env.example)，以下列出最常调整的配置项：

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `STUDIO_IMAGE` | 见 `docker-compose.example.yml` | Docker Compose 使用的镜像地址与标签 |
| `SITE_URL` | `http://localhost:8788` | 工作台外部访问地址，需与 Google OAuth / OIDC 回调域一致 |
| `STUDIO_PASSWORD` / `STUDIO_SESSION_TTL_SECONDS` | 自动生成 / `43200` | Web 登录密码与会话有效期（秒，`300..2592000`） |
| `ENCRYPTION_KEY` | 自动生成 | 数据库敏感凭据加密主密钥（迁移/备份务必妥善保管） |
| `OIDC_ENABLED` / `OIDC_ISSUER_URL` | `0` / 空 | 可选 OIDC 单点登录开关与 Discovery Issuer |
| `GPU_REAL_ENABLED` / `GPU_STORAGE` | `0` / `local` | 真实 Colab GPU 总开关；接入 Drive 时将 `GPU_STORAGE` 设为 `drive` |
| `STUDIO_TIMEZONE` | `Asia/Shanghai` | 本地自然日切日时区，用于今日 CU 统计与每日熔断重置 |
| `MODEL_LIBRARY_LOCAL_STREAM` | `1` | `1` 启用安全权重 16 MiB 分块流式直传 Drive（零宿主机磁盘占用） |
| `NATIVE_COMFY_CONNECTION_MODE` | 自动推断（新部署 `native_ssh`） | `native_ssh` 或 `cloudflare_tunnel` |
| `NATIVE_COMFY_URL` / `NATIVE_COMFY_COMMIT` | 空 / 推荐值 | 原生节点编辑器公网 HTTPS 域名与官方 ComfyUI 40 位提交 SHA |
| `NATIVE_COMFY_IDLE_MINUTES` / `NATIVE_COMFY_MAX_RUNTIME_MINUTES` | `120` / `720` | 原生会话默认空闲回收与硬时限分钟数 |
| `NATIVE_COMFY_DOWNLOAD_MODE` / `NATIVE_COMFY_DOWNLOAD_CONCURRENCY` | `range6` / `6` | Colab 本地 SSD 下载模式（6 路 HTTP Range 206 分段或 `single`） |
| `NATIVE_COMFY_LOCAL_AUTO_CLEANUP` / `NATIVE_COMFY_LOCAL_MIN_FREE_GB` | `true` / `20` | 本地模式下载前自动 LRU 清理旧权重及保留最小剩余空间 |
| `GPU_ACTIVE_KEEPALIVE` / `GPU_IN_VM_SELF_HEAL` / `GPU_AUTO_RECOVERY_ENABLED` | `1` / `1` / `0` | L0 活跃保活、L1/L2 同机自愈与 L3 跨机自动重建开关 |
| `NATIVE_*` 冷启动加速开关组 | `1` | 如 `NATIVE_FAST_SCAN`、`NATIVE_USE_UV`、`NATIVE_ENV_CACHE` 等，可按项置 `0` 回退 |
| `PROMPT_LIBRARY_PROXY_URL` / `LLM_HTTP_PROXY` / `LLM_ALLOW_PRIVATE_ENDPOINTS` | 空 / 空 / `0` | 提示词图库外部代理、LLM 外发代理与内网端点白名单控制 |
| `COLAB_PROXY_URL` | 空 | Studio 后端连接 Google 的 TURN、TURNS 或 SSTP 节点地址。见 [Colab 出站代理](docs/COLAB_PROXY.md)。 |
| `LORA_TRAINING_ENABLED` / `LORA_FIZGIG_PUBLIC_URL` / `LORA_FIZGIG_LISTEN_PORT` | `1` / 空 / `0` | LoRA 炼丹服务端总开关与原生 Fizgig WebUI 独立 HTTPS 域名或本地端口（详见 [LoRA 炼丹指南](docs/LORA_TRAINING.md)） |

### 备份、恢复与版本升级

- **Docker Compose 备份（默认 `studio-data:/data`）**：归档包含一致性 SQLite 快照与数据目录，不含 `.env`（请单独保管 `.env` 与 `ENCRYPTION_KEY`）：

```bash
mkdir -p backups
BACKUP_PATH=$(docker compose exec -T api python scripts/backup.py --output /tmp | python3 -c "import json,sys; print(json.load(sys.stdin)['path'])")
docker compose cp "api:${BACKUP_PATH}" ./backups/
docker compose exec -T api rm -f "${BACKUP_PATH}"
```

- **Docker Compose 恢复**：确认 `.env` 中 `ENCRYPTION_KEY` 与备份一致后执行（脚本在切换前校验完整归档与 SQLite，失败自动回滚）：

```bash
archive=./backups/gpu-studio-YYYYMMDDTHHMMSSZ.tgz
docker compose down &&
docker compose run --rm -T --no-deps api python scripts/restore.py --archive - < "$archive" &&
docker compose up -d --no-build --wait &&
docker compose exec api alembic upgrade head
```

- **本机直接运行**：备份 `PYTHONPATH=api uv run python scripts/backup.py`；停止服务后恢复 `PYTHONPATH=api uv run python scripts/restore.py --archive <归档路径>`。PostgreSQL 请使用 `pg_dump -Fc`。
- **升级服务**：从 v1（v0.4.x 及以前）升级到 v2 请务必先阅读 [v1 → v2 升级与数据迁移指南](docs/MIGRATION_V2.md)；常规小版本升级拉取新镜像或重建后执行 `docker compose exec api alembic upgrade head`。

---

## 开发与验证

后端采用 **Python 3.11+ / FastAPI / SQLAlchemy 2 / Alembic**（`uv` Workspace 管理后端与 `packages/studio-client`），前端采用 **React 19 / TypeScript / Vite 6**（`npm` 管理）。

在仓库根目录执行完整离线自动化验证与构建（全程隔离本地库与 Mock，不申请真实 GPU、不消耗 CU）：

```bash
uv sync --extra test
npm --prefix web ci
uv run ruff check api packages/studio-client/src tests
uv run pytest -q
npm --prefix web run test:contract
(cd web && node --test tests/*.test.mjs)
npm --prefix web run build
```

如需本地 Playwright 端到端浏览器覆盖验证：

```bash
uv run python scripts/verify_offline.py
```

CI 通过 GitHub Actions 手动触发（`workflow_dispatch`），执行前后端测试并在 `amd64` 与 `arm64` 双架构并行构建、发布多架构 GHCR 镜像清单与 14 天离线镜像归档（详见 [`.github/workflows/ci.yml`](.github/workflows/ci.yml) 与 [发布维护说明](docs/GITHUB_RELEASE.md)）。

---

## 文档索引

| 分类 | 文档 |
| --- | --- |
| **升级、账号与预设** | [v1 → v2 升级与数据迁移指南](docs/MIGRATION_V2.md) · [Google Colab 与 Drive 授权配置](docs/OAUTH_SETUP.md) · [凭据健康治理与换号](docs/specs/CREDENTIAL_LIFECYCLE_AND_ACCOUNT_FAILOVER.md) · [内置原生预设工作流](docs/BUILTIN_WORKFLOWS.md) |
| **原生 ComfyUI 与模型库** | [原生 ComfyUI 部署与接入](docs/NATIVE_COMFYUI.md) · [统一模型库指南](docs/MODEL_LIBRARY.md) · [自定义节点持久化](docs/CUSTOM_NODES_PERSISTENCE.md) · [离线工作区管理](docs/specs/NATIVE_COMFYUI_WORKSPACE_MANAGER.md) · [Native SSH 连接设计](docs/specs/NATIVE_COMFYUI_CONNECTION_AND_NATIVE_SSH.md) · [原生重启设计](docs/specs/NATIVE_COMFYUI_RESTART.md) · [启动优化 V1](docs/specs/NATIVE_COMFYUI_STARTUP_OPTIMIZATION.md) · [启动优化 V2](docs/specs/NATIVE_COMFYUI_STARTUP_OPTIMIZATION_V2.md) |
| **LoRA 炼丹工作台** | [LoRA 炼丹工作台指南](docs/LORA_TRAINING.md) · [LoRA 炼丹工作台技术设计](docs/specs/LORA_TRAINING_STUDIO.md) · [分阶段实施与验收追踪](docs/specs/LORA_TRAINING_STUDIO_PROGRESS.md) |
| **提示词、反推与 LLM** | [内置 LLM 提示词助手设计](docs/specs/BUILTIN_LLM_PROMPT_ASSISTANT.md) · [图片提示词反推设计](docs/specs/IMAGE_PROMPT_REVERSE.md) · [图片反推体验增强](docs/specs/IMAGE_REVERSE_UX_ENHANCEMENT.md) |
| **算力、账本与容灾** | [权威 CU 账本与两道熔断](docs/CU_ACCOUNTING_AND_FUSES.md) · [Google Drive 存储治理设计](docs/specs/GOOGLE_DRIVE_STORAGE_GOVERNANCE.md) · [主动保活与 L0–L3 自动恢复](docs/specs/GPU_AUTO_RECOVERY.md) · [Colab 运行时执行协议](docs/RUNTIME_PROTOCOL.md) |
| **API 与 Agent** | [Studio HTTP API 调用文档](docs/API调用文档.md) · [Agent CLI 指南 (`ccs`)](docs/AGENT_CLI.md) · [Agent MCP 指南 (`ccs-mcp`)](docs/AGENT_MCP.md) · [独立客户端包 (`colab-studio-client`)](packages/studio-client/README.md) |
| **安全、发布与归档** | [安全说明](SECURITY.md) · [GitHub 维护与发布说明](docs/GITHUB_RELEASE.md) · [v1 过时文档与历史发布归档索引](docs/archive/README.md) |

---

## 上游致谢与许可证

- 本项目基于 [TizenryA/colab-gpu-studio](https://github.com/TizenryA/colab-gpu-studio) 持续演进，沿用 [GNU AGPL-3.0](LICENSE) 许可证。
- 原生 ComfyUI 网关代理与隧道机制参考了 [FireTable/comfy-colab-kit](https://github.com/FireTable/comfy-colab-kit)，其 MIT 许可声明保留于 [docs/licenses/comfy-colab-kit.txt](docs/licenses/comfy-colab-kit.txt)。
- LoRA 炼丹与原生修丹工作台集成锁定提交的 [shootthesound/Fizgig](https://github.com/shootthesound/Fizgig)（Apache-2.0 许可）。
- ComfyUI、ComfyUI-Manager、Fizgig、第三方自定义节点与各模型权重均受其各自独立许可证约束，本仓库不内置第三方模型权重。
