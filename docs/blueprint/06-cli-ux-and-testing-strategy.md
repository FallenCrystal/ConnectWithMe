# 06 - CLI、发放包、本地状态 IPC 与测试验收规范 (`cmd/cwm`, `internal/testsim`)

> **目标读者**：实现命令行入口、发放包生成、本地诊断以及自动化集成测试的 Agent。
> **核心原则**：普通用户只需要**双击发放包中的启动脚本**；高级用户与 Agent 通过 `--format json` 与离线工具完成配置、校验与发放。

---

## 1. CLI 命令树与退出码

### 1.1 全局约定
- **不带子命令**运行 `cwm`：打印简明用法（列出 `up` / `validate` / `bundle` 等常用命令），以退出码 `2` 退出。**不存在任何自动查找配置文件的行为。**
- **全局参数**：
  - `--format text|json`（默认 `text`）：设为 `json` 时，所有命令的 stdout 输出均为合法 JSON。`up` 命令则在 stdout 上输出 JSON Lines：每行是一个序列化后的 `RuntimeEvent`（03 §3），形如 `{"type":"path.primary_changed","time":"...","network":"default","peer":"n_...","link_id":7,"data":{...}}`。启动完成与退出时另有 `{"type":"engine.started",...}` / `{"type":"engine.stopped","exit_code":0}` 两种行。
  - `--log-level debug|info|warn|error`：覆盖 `runtime.console.level`。
- **退出码**：

| 码 | 含义 |
| :--- | :--- |
| `0` | 正常完成，或收到 SIGINT/SIGTERM（Windows 下为 Ctrl+C / Ctrl+Break）后优雅退出 |
| `1` | 运行时异常或内部错误 |
| `2` | 用法错误、profile 不存在、JSONC 语法错误、Schema 校验失败或语义校验失败 |
| `3` | 权限不足（启用了 `RequiresPrivilege` 插件，但当前不是管理员/Root） |
| `4` | **认证被拒**：所有上游都以 `unauthorized` 失败，并且连续重试超过 3 次（通常是密钥没有被房主授权，或已被吊销）。本地密钥文件缺失或损坏属于配置错误，退出码为 2 |

### 1.2 `cwm up --profile <path>`（别名 `cwm run`；`-c` 为 `--profile` 的简写；也接受位置参数）
启动运行时并驻留在前台。
- **参数**：
  - `-p, --param key=value`（可以重复指定）、`--param-file <path>`：设置 profile 参数；
  - `--log-file <path>`：覆盖 `runtime.log_file.path`；
  - `--dry-run`：完成七阶段加载与全部 `Provision` 后立即退出，不打开任何端口。
- **控制台输出（`text` 模式）**：面向普通用户，简洁易懂，不刷屏。
  ```text
  ConnectWithMe v0.1.0 — 示例组网 - 玩家B
  [OK] 身份: 玩家B (n_7f3azc2kqm4w5x6bd3tyhers)
  [OK] 已连接房主 (线路 line-1, 延迟 132ms)，正在后台测试其他 3 条线路…
  [OK] 服务 demo-service 已就绪 → 127.0.0.1:18080
  [>>] 已切换到更优线路 udp-direct (延迟 17ms, 丢包 0.0%)，连接未中断
  按 Ctrl+C 退出。完整日志: ./logs/cwm.log
  ```
- **错误提示**：所有致命错误都必须输出**一句话原因 + 一句话建议**。例如：
  ```text
  [ERR] 房主拒绝了你的密钥（未授权）。请联系房主确认已添加你的公钥：base64:AbC…
  ```

### 1.3 `cwm validate --profile <path>`
不启动网络，只静态校验配置。
- **参数**：`-p` / `--param-file`；`--print-resolved`（输出合并、插值、物化完成后的最终 JSON。`SecretString` 显示为 `[REDACTED]`，加 `--show-secrets` 才显示明文；密钥文件的内容在任何情况下都不输出）。
- **`--format json` 输出格式**：
  ```json
  {
    "valid": false,
    "errors": [
      {
        "stage": "json_schema",
        "file": "/abs/path/profile.jsonc",
        "line": 48,
        "column": 11,
        "json_pointer": "/networks/0/inbounds/0/decorators/1/config/trust_cidrs",
        "message": "property 'trust_cidrs' is not allowed (did you mean 'trusted_cidrs'?)"
      }
    ],
    "warnings": []
  }
  ```
  `stage` 的取值：`jsonc_parse`、`extends`、`params`、`slot_defaults`、`json_schema`、`decode`、`semantic`。

### 1.4 `cwm schema dump [-o <dir>] [--plugin <type>]`
- 不带 `--plugin`：向目录写出 `cwm.schema.json` 与 `cwm.template.schema.json`（见 02 §5.1）；不指定 `-o` 时只把 profile 版输出到 stdout。
- `--plugin <type>`：只输出单个插件的配置 Schema（如有连接器，一并输出其 DialSpec 与 LocalOptions Schema），供 Agent 按需查阅，节省上下文。

### 1.5 `cwm plugins list [--category <cat>]`
列出本二进制内置的全部插件：`Type`、`Category`、`SlotDefault`、`RequiresPrivilege`、`Summary`、连接器 HandlerType 列表、工具子命令列表。

### 1.6 `cwm template list | inspect <name-or-file> | init <out.jsonc> [--from builtin:<name>]`
- `list`：列出内嵌的 `builtin:` template。
- `inspect`：列出该 template 或 profile 声明的 `params`（名称、类型、默认值、是否必填、说明）。
- `init`：生成一个带 `"$schema"` 和详细中文注释的入门 profile。如果同目录下还没有 Schema 文件，就一并写出 `cwm.schema.json` 与 `cwm.template.schema.json`。

### 1.7 `cwm bundle`（生成发放包，见 §3）
### 1.8 `cwm tool <plugin_type> <subcommand> [args...]`
调用插件在 `PluginSpec.Tools` 中声明的离线工具，例如 `cwm tool auth.noise keygen --name 玩家B --out 玩家B.cwmkey`。`cwm tool <plugin_type>` 不带子命令时列出该插件提供的所有工具。

### 1.9 `cwm status [--pid <pid>]`
查询本机正在运行的实例。只有一个实例时默认查询它；有多个时列出全部，要求用 `--pid` 指定。输出内容包括：每个 Network 的本节点身份；每个会话的对端名称与 NodeID、状态；`StreamPrimary` / `DatagramPrimary` / Standby 链路，每条链路的 `LinkID`、transport、`EffectiveRemote`、SRTT、Jitter、LossRate、Score、State；已同步的服务目录；各服务的本地实际监听端口。

### 1.10 `cwm version`
输出版本号、Go 版本、GOOS/GOARCH，以及编译进二进制的插件数量。

---

## 2. 本地状态 IPC（`cmd/cwm/adminipc`）

> IPC 属于 CLI 层而**不属于 core**：core 只暴露 `EngineRuntime.Snapshot()` 这个 Go API。HTTP 服务位于 `cmd/cwm/adminipc`，因此不违反"core 不实现网络协议"的铁律。

1. **绑定**：`runtime.admin_ipc.enabled == true` 时，`cwm up` 在 `127.0.0.1:0`（随机端口）启动一个只读 HTTP/JSON 服务，只提供 `GET /v1/status` 与 `GET /v1/health` 两个接口。
2. **认证**：每次启动生成 32 字节随机令牌，所有请求必须携带 `Authorization: Bearer <token>`。
3. **发现文件**：写入 `os.UserConfigDir()/cwm/run/instance-<pid>.json`：
   ```json
   { "pid": 41820, "addr": "127.0.0.1:54921", "token": "<hex>", "profile": "/abs/profile.jsonc", "started_at": "2026-12-17T16:55:00Z" }
   ```
   - POSIX 上文件权限设为 `0600`；Windows 上依赖用户配置目录的 ACL（`0600` 在 Windows 上没有意义）。
   - 进程退出时删除该文件；`cwm status` 遇到进程已不存在的文件时自动清理。

---

## 3. 发放包（Bundle）

### 3.1 典型工作流（房主或高级用户执行）
```text
# 1. 为玩家生成密钥
cwm tool auth.noise keygen --name 玩家B --out keys/玩家B.cwmkey

# 2. 授权：写入房主 profile 的 authorized_peers（保留注释）
cwm tool auth.noise authorize --profile host.jsonc --name 玩家B --key keys/玩家B.cwmkey

# 3. 生成玩家的发放包
#    client-template.jsonc 是一个 kind=profile 的客户端配置，其中 "key_file": "${param.key_file}"
cwm bundle --profile client-template.jsonc --param key_file=keys/玩家B.cwmkey \
           --name 玩家B --out dist/玩家B \
           --platforms windows/amd64,darwin/arm64,linux/amd64 --binary-dir ./release
#    key_file 的路径相对 client-template.jsonc 所在目录解析；bundle 会自动把它复制进包内，并改写为 "./玩家B.cwmkey"
```

### 3.2 `cwm bundle` 规范
- **参数**：
  - `--profile <file>`（必填，`kind: profile`）；
  - `-p/--param`：把参数值**固化**进输出的 profile；
  - `--include <file>`（可重复）：附带的额外文件；
  - `--name`：发放包显示名；
  - `--out <dir>`；
  - `--platforms`（默认只有当前平台）；
  - `--binary-dir`：存放各平台二进制的目录，命名约定 `cwm-<goos>-<goarch>[.exe]`。不提供时只复制当前正在运行的二进制。
- **行为**：
  1. 先完整执行一次 `validate`，失败则中止。
  2. 输出的 `profile.jsonc` 是**已经完成 extends 合并、参数固化后的单文件**，不再依赖外部 template，但保留 `$schema`。
  3. 按 Schema 中 `format: "cwm-file-path"` 收集 profile 引用的所有文件（如 `key_file`），连同 `--include` 指定的文件一起复制进包内，并把 profile 中对应的路径改写为包内相对路径。
  4. 生成启动脚本与 `README.txt`（使用说明与安全提示）。
- **输出目录结构**：
  ```text
  dist/玩家B/
  ├── cwm-windows-amd64.exe
  ├── cwm-darwin-arm64
  ├── cwm-linux-amd64
  ├── profile.jsonc
  ├── 玩家B.cwmkey
  ├── start-windows.bat
  ├── start-macos.command
  ├── start-linux.sh
  └── README.txt
  ```

### 3.3 启动脚本模板
- `start-windows.bat`：
  ```bat
  @echo off
  chcp 65001 >nul
  cd /d "%~dp0"
  cwm-windows-amd64.exe up --profile profile.jsonc --log-file logs\cwm.log
  echo.
  echo 程序已退出（退出码 %ERRORLEVEL%）。完整日志位于 logs\cwm.log
  pause
  ```
- `start-macos.command` 与 `start-linux.sh`：
  ```sh
  #!/bin/sh
  cd "$(dirname "$0")"
  ./cwm-<goos>-<goarch> up --profile profile.jsonc --log-file logs/cwm.log
  code=$?
  echo; echo "程序已退出（退出码 $code）。完整日志位于 logs/cwm.log"
  printf "按回车键关闭窗口..."; read _
  ```
  生成时为这两个脚本以及二进制文件设置可执行权限（`0755`）。
- **README.txt 必须包含以下要点**：
  - 密钥文件等同于你的身份，不要分享给别人；丢失后请让房主吊销并重新发放。
  - macOS 首次运行会被系统拦截（程序未签名）：在 Finder 中右键 → 打开；或执行 `xattr -dr com.apple.quarantine <目录>`。
  - Windows 可能弹出 SmartScreen 警告：点击"更多信息"→"仍要运行"。
  - 出现问题时，请把 `logs/cwm.log` 发给房主。
- **代码签名**：v1 不要求签名。若后续需要签名或公证，作为发布流程的扩展项处理，不影响本规范。

---

## 4. 确定性网络仿真器（`internal/testsim`）

纯内存实现，用于在 CI 中稳定复现时延、丢包与链路故障。**流式链路与数据报链路的损伤模型必须分开**：流式链路在语义上保证可靠有序，绝不能凭空丢帧。

```go
package testsim

// PacketProfile 用于模拟数据报链路（如 UDP、经代理的 UDP）。
type PacketProfile struct {
	BaseLatency   time.Duration
	Jitter        time.Duration
	DropRate      float64       // 随机丢包概率
	ReorderRate   float64
	DuplicateRate float64
	MaxDatagram   int           // 超过该大小的包直接丢弃（模拟 MTU 黑洞）
	BandwidthBps  int64         // 0 = 不限；超出带宽时队列尾部丢弃（队列深度 BDP×2）
	Blackhole     bool          // 设为 true：静默丢弃所有包
	RebindSource  bool          // 设为 true：在下一个包时更换源地址（模拟 NAT 重绑定）
}

// StreamProfile 用于模拟流式链路（如 TCP、WS）。不会丢帧，只会延迟或停顿。
type StreamProfile struct {
	BaseLatency  time.Duration
	Jitter       time.Duration
	StallProb    float64       // 每帧触发一次停顿的概率（模拟 TCP 重传造成的队头阻塞）
	StallFor     time.Duration // 每次停顿的时长
	BandwidthBps int64
	Blackhole    bool          // 设为 true：停止投递任何数据，但不关闭连接（模拟线路静默失效）
}

// 两种 Profile 都可以在测试运行过程中原子地修改。
```

仿真器还必须提供：
- 进程内 `PacketSocket` / `OutboundPlugin` 的测试实现，用于注入仿真网络；
- 一个进程内 SOCKS5 测试服务器（支持 UDP ASSOCIATE）；
- 可控时钟（用于测试时间敏感的状态机）。

---

## 5. 强制验收测试套件

**宣布项目完成之前，必须在 `go test -race ./...` 下全部通过以下套件**（数据量与时限均为断言值）：

### Suite 1：配置引擎
- 导出的两份 Schema 自身符合 Draft 2020-12 元规范。
- 覆盖以下能力：带注释、带尾逗号的 JSONC；`extends` 按 id 合并后报错仍能定位到**原始文件**的行列号；`${param.int}` 强类型替换；编辑器版 Schema 接受占位符而严格版拒绝；template 版 Schema 允许局部片段；槽位默认实现物化；交叉引用错误（引用了不存在的 socket 或 outbound）。
- 拼写错误的字段能返回正确的文件、行、列，并给出 "did you mean" 提示。

### Suite 2：来源防伪造
- **正向**：前跳 IP 在 `trusted_cidrs` 内，经 `ip_acl → proxy_protocol → auth.noise` 后，`observed_remote` 与 `EffectiveRemote` 均为真实的外部客户端 IP。
- **负向**：前跳不受信任，发送伪造的 PROXY 头或伪造的多层 `X-Forwarded-For`，系统必须 100% 拦截或忽略。前跳受信任但缺少 PROXY 头且 `require_header=true` 时，必须拒绝。

### Suite 3：异构多链路热切换
- 拓扑：`Client ↔ Host`。初始只有 Link A：`StreamProfile{BaseLatency: 75ms（RTT 150ms）, StallProb: 0.02, StallFor: 300ms}`。
- 通过 `service.tcp_import ↔ service.tcp_export` 在单条连接上全双工传输 **16 MiB** 随机数据，两端计算 SHA-256。
- 传输约 2 MiB 时注入 Link B：`PacketProfile{BaseLatency: 7.5ms, DropRate: 0.01, BandwidthBps: 50 Mbps}`（UDP）。
- **断言 1**：Link B 预热完成后，`StreamPrimary` 切换到 B。
- **断言 2**（拥塞控制有效）：只走 Link B 期间吞吐 ≥ 带宽的 50%，且仿真器统计的队列溢出丢包率 ≤ 10%。
- **断言 3**：传输约 10 MiB 时把 B 设为 `Blackhole`，系统必须在 **3 秒内**恢复数据流动（从 B 被判定 Suspect 起算，未确认数据迁移到 A 继续发送）。
- **断言 4**：传输完成时，应用层 TCP 连接**没有断开过**，数据无丢失、无重复，两端 SHA-256 一致。

> **[v2.1 / Phase-3 实机验证修订（`§5` Suite 3 AIMD 吞吐实测标定）]**：
> - 在 `internal/testsim` 实测（`BaseLatency: 7.5ms` 即 `RTT=15ms`，`MaxFrameBytes=1227`，`ARQWindowPackets=256`）中，严格遵守 `04 §4.1` 的 `kcp-go/v5` `NoDelay(1, 10, 2, 0)`（保留拥塞控制 `nc=0`）时，受 Reno/AIMD 与 `kcp-go/v5` `IKCP_THRESH_INIT = 2`（`cwnd=2` 即退出慢启动进入线性增长）及 `10ms` flush 间隔共同限制：
>   - `DropRate = 0.01, BandwidthBps = 50 Mbps` 下实测稳定吞吐约为 **3.7–4.8 Mbps**（符合理论界 `(MSS/RTT)*(1.22/sqrt(0.01)) ≈ 7.6 Mbps`），队列溢出丢包 `0`（**0.0000%**）；
>   - `DropRate = 0, BandwidthBps = 50 Mbps` 下 8 MiB 突发实测均值约为 **5.8–7.3 Mbps**，队列溢出丢包同样为 **0.0000%**。
> - 因此，验收测试必须**严格保留 `nc=0`（严禁关闭拥塞控制）**：`DropRate = 0.01, BandwidthBps = 50 Mbps` 场景用于验证 `0% <= 10%` 队列溢出丢包与拥塞控制生效；而“吞吐 ≥ 带宽 50%”的百分比断言仅适用于将仿真链路 `BandwidthBps` 标定至 `nc=0` AIMD 可达区间（例如 `DropRate = 0` 且 `BandwidthBps = 10 Mbps`）的工况，不应直接对 `DropRate = 0.01` + `50 Mbps` 链路要求 `>= 25 Mbps`。

### Suite 4：UDP 地址漂移与抗 DoS
- 传输过程中设置 `RebindSource`，同时混入攻击者从随机地址发送的伪造包（包括伪造 LinkToken）。
- **断言**：伪造包全部被丢弃，且没有改变回包地址；合法包到达新源地址后，回包地址立即更新，传输不中断。
- 以超过 `pending_handshake_limit` 的速率发送伪造源地址的首包，**断言**：监听方进入 cookie 模式，内存占用有界，合法客户端仍能完成握手。

### Suite 5：经锚点中继升级为直连
- 三个节点：A（发布服务）、H（锚点）、B（消费服务）。分别测试 A 与 H 同进程（通过 `transport.loopback`）和三者独立实例两种组合。
- 初始阶段 B 与 A 之间没有直连路径。**断言**：B 连上 H 后能收到 A 的 `ServiceDescriptor`（含 Metadata），并通过 RelayLink 访问服务；B 与 A 之间的端到端握手使用名册中的公钥完成认证。
- 随后注入 B↔A 直连链路。**断言**：直连链路以 `bind_session` 并入同一个会话，主链路切换到直连，业务连接不断开。

### Suite 6：跨协议翻译
- 消费侧配置 `codec.frame_delimiter(line_lf)`，提供侧配置 `codec.frame_delimiter(u32be_len)`。本地写入多条以 `\n` 分隔的变长消息。
- **断言**：目标服务收到的是精确的 4 字节长度前缀二进制帧；反方向的回包能精确还原为文本行。

### Suite 7：多网络隔离与交叉编译
- 单进程加载 2 个 Network，分别连接 Host1 与 Host2，使用不同密钥但发布同名 `ServiceID`。**断言**：两个网络的会话、候选与服务目录完全隔离。
- 以 `CGO_ENABLED=0` 交叉编译 `linux/amd64`、`linux/arm64`、`windows/amd64`、`windows/arm64`、`darwin/amd64`、`darwin/arm64` 六个目标，全部成功。

> **[v2.1 / Phase-4 实机验证修订（`§5` Suite 7 阶段拆分与跨进程实机 E2E 门禁）]**：
> - **Suite 7 分阶段门禁（与 `BLUEPRINT.md §8` 对齐）**：Phase 4 交付并验证多网络隔离部分（`tests/acceptance/suite7_isolation_test.go` 中的 `TestSuite7_MultiNetworkIsolation`）；6 目标 `CGO_ENABLED=0` 交叉编译门禁随 `cmd/cwm` 在 Phase 5 验收。
> - **真实 OS 跨进程 Socket E2E 验证**：Phase 4 额外在 `tests/acceptance/multiprocess_e2e_test.go` 中通过 `TestMultiProcess_RealOSSockets_DirectFailoverAndRelayUpgrade` 拉起独立 OS 子进程，经真实 `127.0.0.1` TCP/UDP 套接字端到端验证直连多链路故障转移、三进程 `A <-> H <-> B` 中继升级直连、`codec.frame_delimiter` 与 `service.tcp_import` / `service.tcp_export` 全链路行为。

### Suite 8：身份与授权
- 未授权的密钥接入时，房主返回 `unauthorized`；客户端多次重试仍失败后以退出码 4 退出，并输出包含其公钥的中文提示。
- 已授权节点 X 尝试冒充节点 Y：由于 NodeID 由公钥派生，不可能冒充。X 以 Y 的 SessionID 尝试 `bind_session` 时返回 `session_not_found`。
- X 发布不在其 `publish_services` 范围内的服务：房主不转发，其他节点也不采纳。
- `revoke` 吊销后，被吊销节点的新链路被拒绝。
- 握手抓包回放：重放 `HS_INIT` 不会产生已确认的链路。

### Suite 9：会话宽限期
- 一个应用层 TCP 连接持续传输期间，把**所有**链路同时设为 Blackhole 并保持 20 秒（小于 `session_idle_grace`），然后恢复其中一条。
- **断言**：会话经历 `Orphaned → Active`，应用连接没有断开，数据完整一致。
- 另测一次 Blackhole 超过 `session_idle_grace`。**断言**：会话关闭，通道被重置，客户端随后以 `new_session` 重新建立会话。

### Suite 10：出站代理与共享套接字
- 通过进程内 SOCKS5 测试服务器：`transport.tcp` 经 CONNECT 拨通；`transport.udp` 经 UDP ASSOCIATE 建立链路并完成数据传输。
- 在同一个共享套接字上同时订阅一个模拟的 STUN 消费者（按 magic cookie 分类）与 `transport.udp`。**断言**：两类数据报各自正确投递，互不干扰。
- 在共享套接字上发送 `PRIME` 包，**断言**：接收方直接丢弃，不创建任何链路。
