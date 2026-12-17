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
