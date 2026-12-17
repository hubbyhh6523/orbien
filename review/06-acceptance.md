# Orbien P1–P5 交付验收

P1 基线 `237d39e`，P2 基线 `bdfa4c3`，其余见当前工作区。执行环境为 Linux x86_64；所有测试结果仅限本次记录的构建和配置。

| 范围 | 证据和限制 |
|---|---|
| [P1 客户端](02-architecture.md) | 会话拆分为 8 个子模块；先前干净基线亦可复现两项 P2P 超时。 |
| [P2 服务端](03-server-state.md) | 独立注册中心、重载状态和指标读取接口；6 项新增测试。先前 7 项 UDP 测试在本环境报权限错误。 |
| [P3 跨语言协议](04-protocol-compatibility.md) | [消息清单](04-message-matrix.md) 已复核；29 组离线样例按各自预期通过。定制 Maven 依赖和真实 Java 连接互通尚未验证。 |
| [P4 观测](05-stage-timing.md) | 取流、写入、本地拨号、管理成员及整体视图五项耗时；有开关和离线统计。非性能基准。 |
| P5 浏览器管理端 | 从 `server-ui` 副本按锁文件安装，Node 24.22.1、npm 11.6.2；类型检查通过，Vitest 1033 项通过，47 个文件通过，1 个退役空测试文件 `gh_actions_log.spec.ts` 跳过。生产构建通过。复制到临时目录以免覆盖仓库资产。 |
| P5 本机联调 | `cargo build --locked -p orbien-client -p orbien-server` Debug 构建成功。`tests/e2e/01-tcp.sh`、`02-http.sh`、`03-https.sh`、`06-dashboard.sh` 均通过。非完整 E2E 套件。 |

## 复测入口

在仓库根目录执行，首次运行需要相应工具与依赖。生产发布前应在目标平台复测。

```bash
scripts/test-protocol.sh --standalone
cargo test --workspace --locked --no-fail-fast -- --test-threads=1
(cd server-ui && npm ci && npm run typecheck && npm test && npm run build)
cargo build --locked -p orbien-client -p orbien-server
for test in 01-tcp 02-http 03-https 06-dashboard; do
  BIN_DIR="$PWD/target/debug" RUN_DIR="$(mktemp -d)" bash "tests/e2e/$test.sh" || break
done
```

## P5 工作区最终结果

`CARGO_PROFILE_TEST_DEBUG=0`，本地离线依赖。四包均编译成功，测试命令非零退出，未忽略测试。共享样例在 Rust 计作一个集成测试，不与 Java 或前端数字合并。

| Rust 包 | 通过 | 失败 |
|---|---:|---:|
| orbien-core | 264 | 5 |
| orbien-client | 79 | 2 |
| orbien-server | 325 | 7 |
| orbien-desktop | 25 | 0 |
| 合计 | 693 | 14 |

- 核心库：`punch_accepts_kcp_segment_from_candidate`、`punch_loopback_pair`、`forged_source_response_is_ignored`、`forwarder_caps_sockets_per_visitor`、`forwarder_works_with_ipv6_local_service`。从 `git archive bdfa4c3` 导出源码，单独运行 `orbien-core --lib --test udp_forwarder` 并按上述名称过滤，五项全部复现。此前 P2 双包检查未运行这些测试。
- 客户端：`tcp_streams_reach_backend_concurrently`、`udp_datagrams_exact_and_boundaries_preserved`，P2P 握手超时；P1 在 `f0beffa` 已复现。
- 服务端：同 P2 的 7 项 `udp_forward_*` 测试报 `PermissionDenied`，在 `237d39e` 已复现。不能把所有 14 项归结为同一个原因。

本次未观察到新增失败，但不符合全绿发布条件。请在允许所需网络操作的隔离测试环境复跑未通过的测试，核对完整 Maven 构建、Java 互通及远程 Actions；不能用独立契约测试替代这些步骤。离线脚本还验证了 10 个 JAR 的摘要，模拟损坏缓存时非零退出。未做全套 E2E、生产负载测试或发布。

## 14 项失败复核（`18359f3`，Linux x86_64）

按上面的单线程命令复测两轮（`CARGO_PROFILE_TEST_DEBUG=0 CARGO_NET_OFFLINE=true`），失败名单一致，每轮 693 通过、14 失败、0 忽略，退出码 101。**8 项直接报权限错误，另 6 项的调用路径和回环实验与同一环境限制吻合**。后者不是测试直接返回的权限错误。未改业务代码、断言或超时；仍需在允许 UDP 回环 `send_to` 的主机运行原命令，才能验证这些功能。

独立复现（不依赖 Orbien）：IPv4 和 IPv6 均可绑定，已连接的 `send` 能投递 `ping`，但回显端指定目的地址的 `sendto` 均报 `EPERM`（OS 1）。两端都只用本机回环。

在仓库根目录执行下列命令（Python 3、Cargo）。脚本先独立探测回环，再精确复测下表 14 项；探针失败不会跳过 Rust 测试。仅当双栈探针、Cargo 和全部 14 项都通过时退出码为 0。测试改名或平台条件导致缺项也不会误报全绿。此入口不替代上面的全量测试。

```bash
python3 scripts/test-udp.py
```

| 包 | 测试 | 失败点及环境归因 |
|---|---|---|
| core | `forged_source_response_is_ignored` | STUN Binding 请求发送即报 `EPERM`，尚未验证响应来源。 |
| core | `punch_accepts_kcp_segment_from_candidate` | 探针通过 `send_to` 发送；对端须先收到探针才回 KCP 段，5 秒后结果为 `None`。 |
| core | `punch_loopback_pair` | 双端都依赖探针；`hole_punch.rs:474` 为尝试其他候选而忽略单次发送错误，最终未能双向打通。 |
| core | `forwarder_caps_sockets_per_visitor` | 已观察到恰好两个来源，失败在回复数 0/2，不是套接字上限。回显端忽略 `send_to` 错误。 |
| core | `forwarder_works_with_ipv6_local_service` | `::1` 绑定成功，等待回显超时；独立 IPv6 实验复现回包被拒。 |
| client | `tcp_streams_reach_backend_concurrently` | TCP 流建立前，底层 UDP/KCP 上的握手读取超时，未到并发断言。 |
| client | `udp_datagrams_exact_and_boundaries_preserved` | 同一 `channel_pair` 握手读取超时，尚未发送边界测试载荷。 |
| server | `udp_forward_denied_datagram_dropped` | `ingress_test.rs:724` 首包 `EPERM`，未到拒绝规则。 |
| server | `udp_forward_allowed_datagram_reaches_send_tx` | `:740` 首包 `EPERM`，未到允许转发。 |
| server | `udp_forward_known_visitor_reply_delivered` | `:836` 访客首包 `EPERM`，未建立访客记录。 |
| server | `udp_forward_session_cap_enforced` | `:878` 首个访客发送即 `EPERM`，未到会话上限。 |
| server | `udp_forward_send_error_does_not_kill_writer` | `:910` 正常首包 `EPERM`，并非预期的超大回包错误。 |
| server | `udp_forward_truncated_datagram_dropped_and_counted` | `:952` 发送 2000 字节测试包即 `EPERM`，未到截断计数。 |
| server | `udp_forward_rate_limited` | `:979` 首包 `EPERM`，未触发限流。 |

客户端两项均在 `client/tests/p2p_udp_integration.rs:70` 失败。`client/src/control/p2p.rs` 使用 `kcp-tokio 0.7.0` 的 `UdpTransport`；其 `kcp/transport.rs` 调用 `socket.send_to`，`kcp/actor.rs` 只以 trace 记录发送错误，因此上层可能只看到握手超时。

### GitHub Actions 交叉验证（`18359f3`）

[CI 首轮](https://github.com/hubbyhh6523/orbien/actions/runs/49998937720/attempts/1) 的 [Ubuntu 任务](https://github.com/hubbyhh6523/orbien/actions/runs/49998937720/job/154120254398) 执行 `cargo test --workspace --locked`：707 通过、0 失败、0 忽略。用本地 `scripts/test-udp.py` 的清单逐名核对任务日志，上表 14 项全部为 `ok`。该提交与本地复核版本的 Rust 代码相同；CI 没有运行本地新增脚本。

这不是跨平台全绿。首轮 [Windows](https://github.com/hubbyhh6523/orbien/actions/runs/49998937720/job/154120254617) 的 `tcp_streams_reach_backend_concurrently` 已完成握手，在 `client/tests/p2p_udp_integration.rs:108` 等待流 2 的数据超时，不同于本机第 70 行的握手失败。[macOS](https://github.com/hubbyhh6523/orbien/actions/runs/49998937720/job/154120254406) 的 `real_tcp_prefetched_and_streamed_pipeline_boundaries` 在 `core/tests/http_forward_tcp.rs:112` 读取响应时遇到 `ConnectionReset`，不属于上述 14 项。

### 验收决定（2026-12-17）

**接受 Linux 和 Windows 的全绿结果；macOS 待复验，本次不再重跑。** Linux（Ubuntu）707/707、[Windows 第二轮](https://github.com/hubbyhh6523/orbien/actions/runs/49998937720/job/154384941949) 701/701，原 14 项在两个平台均通过。Windows 首轮流接收超时未复现。[第二轮 E2E](https://github.com/hubbyhh6523/orbien/actions/runs/49998937720/attempts/2) 18/18 通过。

macOS [第二轮](https://github.com/hubbyhh6523/orbien/actions/runs/49998937720/job/154384941221)、[第三轮](https://github.com/hubbyhh6523/orbien/actions/runs/49998937720/job/154425717135) 和[第四轮](https://github.com/hubbyhh6523/orbien/actions/runs/49998937720/job/154437527380) 均因 GitHub 托管 ARM64 Runner 容量不足而取消，未执行测试。首轮 HTTP `ConnectionReset` 尚未复验。GitHub Actions 整体状态仍为 `failure`，本次验收不包含 macOS。
