# 安装、构建与快速上手

本指南介绍如何编译 ConnectWithMe（`cwm`），并在典型部署场景下完成密钥生成、配置校验、节点启动与终端用户发放包打包。

---

## 1. 环境要求与源码构建

ConnectWithMe 采用纯 Go 实现，强制禁用 CGO（`CGO_ENABLED=0`），不依赖系统 C 库或特权驱动，单文件即可运行。

- **Go 工具链**：Go 1.24+（仓库 `go.mod` 当前声明 `go 1.26.0`）
- **运行权限**：默认 32 个标准插件均**无需管理员或 Root 权限**；仅当 profile **显式启用**需要系统特权的 L3 虚拟网卡插件 `service.tun`（声明 `RequiresPrivilege: true`）时，配置阶段 7 才会校验特权，若权限不足则以退出码 **`3`** 退出并提示以管理员/Root 权限运行（未启用 `service.tun` 时完全免提权）。

### 构建当前平台二进制

```bash
CGO_ENABLED=0 go build -trimpath -o cwm ./cmd/cwm
./cwm version
```

如需在构建时注入自定义版本号，可通过 `-ldflags` 覆盖 `ConnectWithMe/cmd/cwm/commands.Version`：

```bash
CGO_ENABLED=0 go build -trimpath \
  -ldflags "-s -w -X ConnectWithMe/cmd/cwm/commands.Version=1.0.0" \
  -o cwm ./cmd/cwm
```

### 六平台交叉编译

`cwm bundle` 支持从 `--binary-dir` 目录自动收集多平台二进制文件，命名约定为 `cwm-<goos>-<goarch>[.exe]`：

```bash
mkdir -p release
for target in \
  linux/amd64 linux/arm64 \
  windows/amd64 windows/arm64 \
  darwin/amd64 darwin/arm64; do
  GOOS=${target%/*}
  GOARCH=${target#*/}
  ext=""
  [ "$GOOS" = "windows" ] && ext=".exe"
  CGO_ENABLED=0 GOOS=$GOOS GOARCH=$GOARCH \
    go build -trimpath -ldflags "-s -w" \
    -o "release/cwm-${GOOS}-${GOARCH}${ext}" ./cmd/cwm
done
```

---

## 2. 场景一：标准房主与客户端组网

本场景演示最常见的端到端拓扑：房主（Anchor Host）将本机的 TCP 服务（如 `127.0.0.1:25565`）发布为逻辑服务 `demo-service`，客户端通过公网 TCP 引导接入，并自动在后台尝试 UDP 直连与反射地址发现，在客户端本机 `127.0.0.1:18080` 暴露该服务。

### 步骤 1：为每个节点生成独立密钥

ConnectWithMe 遵循“身份即密钥”原则：**每个节点必须拥有独立的 X25519 私钥文件（`.cwmkey`）**，严禁多人共用同一把私钥。

```bash
mkdir -p workspace/keys

# 房主密钥
./cwm tool auth.noise keygen --name "Host" --out workspace/keys/host.cwmkey

# 客户端密钥
./cwm tool auth.noise keygen --name "Alice" --out workspace/keys/alice.cwmkey
```

命令会打印每个节点的 `NodeID`、`PublicKey`（`base64:...` 格式）和可直接粘贴的 `PeerEntry` JSON。随时可使用以下命令重新查看某密钥文件的公钥：

```bash
./cwm tool auth.noise pubkey workspace/keys/host.cwmkey
```

### 步骤 2：初始化房主与客户端配置

使用 `cwm template init` 基于内嵌模板生成带中文注释的 JSONC profile，同时在同目录生成 `cwm.schema.json` 与 `cwm.template.schema.json`（供编辑器提供补全与静态校验）：

```bash
./cwm template init workspace/host.jsonc   --from builtin:host-basic
./cwm template init workspace/client.jsonc --from builtin:client-basic
```

查看模板声明的全部参数与约束：

```bash
./cwm template inspect workspace/host.jsonc
./cwm template inspect workspace/client.jsonc
```

### 步骤 3：在房主配置中授权客户端公钥

使用离线工具 `authorize` 将 `Alice` 的公钥追加到 `host.jsonc` 的 `authorized_peers` 中。该工具基于 `hujson` 实施 RFC 6902 JSON Patch，**完整保留原文件的注释与格式**：

```bash
./cwm tool auth.noise authorize \
  --profile workspace/host.jsonc \
  --name "Alice" \
  --key workspace/keys/alice.cwmkey
```

如果需要允许某客户端自行发布匹配特定前缀的服务（例如 `room-*`），可附加 `--publish` 参数（可重复指定）：

```bash
./cwm tool auth.noise authorize \
  --profile workspace/host.jsonc \
  --name "Bob" \
  --key workspace/keys/bob.cwmkey \
  --publish "room-*"
```

如需吊销某成员访问权限，运行 `revoke`（会将对应条目的 `disabled` 置为 `true`），随后执行 `cwm reload`（或发送 `SIGHUP` / 开启 `runtime.reload.watch`）即可在不重启房主、不中断其他成员连接的前提下于 1 秒内即时踢出该成员并更新名册：

```bash
./cwm tool auth.noise revoke --profile workspace/host.jsonc --name "Alice"
./cwm reload
```

### 步骤 4：静态校验配置与预演启动

在真正打开端口前，使用 `validate` 执行七阶段静态校验，并可用 `--dry-run` 验证所有插件的 `Provision`（如密钥文件可读性与格式）：

```bash
# 校验房主配置
./cwm validate --profile workspace/host.jsonc \
  -p key_file=./keys/host.cwmkey \
  -p public_address=198.51.100.10:17001 \
  -p target_address=127.0.0.1:25565

# 预演装配（不打开任何网络端口）
./cwm up --dry-run --profile workspace/host.jsonc \
  -p key_file=./keys/host.cwmkey \
  -p public_address=198.51.100.10:17001 \
  -p target_address=127.0.0.1:25565
```

> **路径解析提示**：`key_file` 等 `FilePath` 类型的相对路径**始终以顶层 `--profile` 文件所在目录为基准**（上例为 `workspace/`），而不是以当前 Shell 工作目录为基准。

### 步骤 5：启动节点并查询状态

**房主端**：

```bash
./cwm up --profile workspace/host.jsonc \
  -p key_file=./keys/host.cwmkey \
  -p public_address=198.51.100.10:17001 \
  -p target_address=127.0.0.1:25565
```

**客户端**（将 `<HOST_PUBLIC_KEY>` 替换为步骤 1 得到的房主 `base64:...` 公钥）：

```bash
./cwm up --profile workspace/client.jsonc \
  -p key_file=./keys/alice.cwmkey \
  -p host_public_key="<HOST_PUBLIC_KEY>" \
  -p host_address=198.51.100.10:17001 \
  -p local_port=18080
```

在另一终端查询运行状态：

```bash
./cwm status
```

`status` 输出示例：

```text
ConnectWithMe 0.1.0 (PID 41820, IPC 127.0.0.1:54921)
Profile:    /abs/path/to/workspace/client.jsonc
StartedAt:  2026-12-18T01:40:00Z

Network [default] Local: Alice (n_...)
  LocalEndpoints:
    - service.tcp_import#0.listen -> tcp:127.0.0.1:18080
  Catalog:
    - demo-service (owner=n_..., kind=tcp.forward, delivery=reliable_ordered)
  Sessions:
    * Peer: host (n_...)  SessionID=...  State=active
      Paths: StreamPrimary=#2  DatagramPrimary=#2  Standby=[#1]
        - Link #1 [active] transport=tcp remote=tcp:198.51.100.10:17001 srtt=42ms jitter=3ms loss=0.00% score=48.0
        - Link #2 [active] transport=udp remote=udp:198.51.100.10:17002 srtt=16ms jitter=1ms loss=0.00% score=18.0
```

---

## 3. 场景二：打包面向普通用户的跨平台发放包

对于不熟悉命令行或配置文件的成员，房主/管理员应使用 `cwm bundle` 生成独立发放包：

```bash
./cwm bundle \
  --profile workspace/client.jsonc \
  -p key_file=./keys/alice.cwmkey \
  -p host_public_key="<HOST_PUBLIC_KEY>" \
  -p host_address=198.51.100.10:17001 \
  -p local_port=18080 \
  --name "示例组网 - Alice" \
  --out dist/Alice \
  --platforms windows/amd64,darwin/arm64,linux/amd64 \
  --binary-dir ./release
```

执行过程与产物说明：
1. 自动运行完整七阶段 `validate`，校验失败立即中止。
2. 将 `extends` 继承与 `-p` 参数全部固化为独立的单文件 `profile.jsonc`。
3. 自动扫描 Schema 中带 `format: "cwm-file-path"` 的引用文件（如 `alice.cwmkey`、`cert_file` 等）以及 `--include` 指定的附加文件，复制到发放包内，并将 `profile.jsonc` 中的路径改写为包内相对路径（密钥文件在 POSIX 上自动设为 `0600` 权限）。
4. 生成跨平台二进制、启动脚本（带日志输出与退出暂停，防止窗口闪退）及 `README.txt`。

生成目录结构：

```text
dist/Alice/
├── cwm-windows-amd64.exe
├── cwm-darwin-arm64
├── cwm-linux-amd64
├── profile.jsonc
├── alice.cwmkey
├── start-windows.bat
├── start-macos.command
├── start-linux.sh
└── README.txt
```

> **仅打包当前平台**：若省略 `--platforms` 与 `--binary-dir`，`cwm bundle` 默认复制当前正在运行的 `cwm` 可执行文件，仅打包本机平台。

---

## 4. 场景三：位于端口转发 / 反向代理之后的房主

当房主位于本地端口转发器、内网穿透客户端或 HAProxy / Nginx 四层反代之后时：
- **安全要求**：入站端口应仅绑定本地回环（如 `127.0.0.1:17001`，在 Windows 上还可避免触发防火墙弹窗），并通过 `decorator.ip_acl` 限制仅允许本机转发器接入，再通过 `decorator.proxy_protocol` 在核验前跳 IP 命中 `trusted_cidrs` 后提取真实客户端 IP。

初始化并使用内置 `builtin:host-forwarded` 模板：

```bash
./cwm template init workspace/host-fwd.jsonc --from builtin:host-forwarded

./cwm tool auth.noise authorize \
  --profile workspace/host-fwd.jsonc \
  --name "Alice" \
  --key workspace/keys/alice.cwmkey

./cwm up --profile workspace/host-fwd.jsonc \
  -p key_file=./keys/host.cwmkey \
  -p listen_local=127.0.0.1:17001 \
  -p public_address=relay.example.com:7001 \
  -p target_address=127.0.0.1:25565
```

如果上游使用 WebSocket 反向代理（如 Nginx / Caddy / CDN 边缘节点），可将入站 transport 改为 `transport.ws`，并串联 `decorator.http_forwarded` 核验 `Forwarded` / `X-Forwarded-For` / `X-Real-IP`（自右向左回溯受信任代理，防止客户端伪造头部）。详见 [内置标准插件参考](plugins.md#3-装饰器插件decorator)。

---

## 5. 场景四：客户端经由 SOCKS5 代理出站

当客户端所在网络需要经由本地或远端 SOCKS5 代理访问外部时，可使用 `builtin:client-socks5` 模板：

```bash
./cwm template init workspace/client-socks5.jsonc --from builtin:client-socks5

./cwm up --profile workspace/client-socks5.jsonc \
  -p key_file=./keys/alice.cwmkey \
  -p host_public_key="<HOST_PUBLIC_KEY>" \
  -p host_address=198.51.100.10:17001 \
  -p socks5_server=127.0.0.1:1080 \
  -p local_port=18080
```

`outbound.socks5` 同时支持 TCP `CONNECT`、UDP `ASSOCIATE`（在 `packet_sockets` 中指定 `"outbound": "socks5_proxy"` 即可）以及多层代理链（通过 `upstream` 字段指向另一个 outbound 实例，最大深度 4）。

---

## 6. 进阶扩展能力提示（Phase 6）

在基础组网跑通后，可按需在配置中启用 Phase 6 内置扩展插件，全部通过标准 JSONC 配置驱动，无需改动内核：

- **NAT 穿透直连**：在 `discovery[]` 中组合 `discovery.stun`（经共享 UDP 套接字或 SOCKS5 `UDP ASSOCIATE` 探测反射地址）与 `discovery.udp_punch`（双向协调 `PRIME` 预热打洞），实现两端 NAT 后自动从锚点中继升级为直连。
- **动态端口服务与局域网发现**：房主端使用 `service.dynamic_probe` 自动扫描并发布随机端口服务，客户端使用 `service.lan_beacon` 自动动态绑定本地端口并发送 UDP 局域网广播/组播发现信标。
- **L3 虚拟网卡组网**：启用 `service.tun` 在节点间承载 IPv4/IPv6 流量（支持 `auto_subnet` 按 `NodeID` 确定性派生私网 IP 与源 IP 防伪造校验）。注意：启用 `service.tun` 需要管理员/Root 权限（权限不足时 Stage 7 返回退出码 `3`），Windows 上还需准备 `wintun.dll`（可通过 `wintun_dll` 字段指定并由 `cwm bundle` 自动打包）。
- **外部进程与 WASM 插件**：使用 `{codec,decorator,service}.external_process` 或 `{codec,decorator,service}.wasm` 挂载任意语言编写的扩展。

---

## 下一步

- 深入学习 JSONC 继承、参数插值、`runtime.reload` 热重载监听与安全策略：[Config-as-Code 配置指南](configuration.md)
- 查阅全部 33 个内置插件的配置参数：[内置标准插件参考](plugins.md)
- 掌握 `cwm reload` 热重载、诊断输出、Admin IPC、结构化 `slog` 脱敏与排障：[CLI、本地 IPC 与运维排障](cli-and-operations.md)
- 查看 Phase 6 完整工程规范：[07 - Phase 6 扩展能力、插件人机工程、配置热重载与结构化日志规范](blueprint/07-phase6-extensions-and-hardening.md)
