# P2-01 服务端状态清点

基线 `237d39e`。本阶段仅静态阅读，不修改服务端行为。以下路径相对于 `server/src/`。

## 结论

`service/session_registry.rs:49` 是 `impl Service`，并无独立的 `SessionRegistry` 实例。此前架构图中的注册中心是逻辑职责。建议先把读取和变更入口收敛到方法，再迁移字段，不要把整个 Service 包进一把新锁。

| 状态 | 所有者与寿命 | 访问方式及定位 |
|---|---|---|
| 启动配置、最近应用配置 | Service，进程内 | `service/mod.rs:68–79,459–588`：`cfg` 是启动配置；`reload_lock` 串行化重载，`last_applied` 用于变更对照。策略和 API Key 存储分别更新，不应把最近提交的配置等同于所有运行参数。 |
| 在线索引 | Service，单条记录对应当前会话实例 | `service/mod.rs:80,745–746`：按会话 ID 查找并克隆 `Arc<Control>`；移出索引不等于实例已销毁。 |
| 离线摘要、重连历史 | Service，跨会话保留 | `service/mod.rs:81–83,601–661`：各自独立加锁；前者是离线快照，后者提供事件与累计值。 |
| 网关与指标 | Service 持有，Control 共享 | `service/mod.rs:84–95,265–283`、`control/session/mod.rs:210–225`：网关及内存指标跨会话共享，流量计数可选持久化，不等于会话持久化。 |
| 控制流、数据池、隧道、健康状态、后台任务 | 单个 Control | `control/session/mod.rs:143–249,1032–1062`：关闭标志防止重复执行清理，通知等待者、保存隧道摘要、关闭隧道及写端、停止并回收后台任务。 |

## 状态变更路径与重构约束

1. 上线与替换：`service/session_registry.rs:283–304` 先移除离线摘要，再插入在线表。替换时在在线表锁外关闭旧实例，并记录 `Replaced`。这是分步操作，不是原子快照。
2. 正常退出：同文件 `315–376` 记录重连事件和隧道摘要，关闭后通过 `Arc::ptr_eq` 判断当前实例是否仍占有索引。旧实例不能移除同 ID 的新实例；表中已有新实例时不走此处的离线写入。
3. 管理端主动下线：`service/mod.rs:664–703` 先移除映射，再采集摘要、写离线记录并请求断开。保留排除服务端推送隧道的语义。此路径也需要纳入后续索引封装。
4. 管理视图：`service/dashboard_view.rs:20–42` 在持有在线、离线表锁期间等待重连统计和各会话的隧道、健康读操作。可能延长其他读写等待，尚未量测，不据此断言存在死锁或性能故障。

## P2-02 建议的首个可验证改动

先定义管理视图所需的快照语义。若允许瞬时快照，在表锁内只采集在线实例引用及离线展示字段，释放锁后再读会话详情；保持现有排序和字段语义，评估离线摘要复制开销。先补测试再改代码：

- 同 ID 替换后旧任务退出，新实例仍在线；
- 主动下线和普通断开均保留应展示的摘要，不保留推送隧道；
- 管理查询与替换并发时，同一 ID 不重复展示，重连计数和健康字段与约定一致；
- 用确定性的同步点阻塞单会话详情读取，验证全局索引操作是否仍可完成。

本轮没有执行服务端测试或基准测试。以上为后续验收计划，不是测试结果。

## P2-02 管理视图成员快照

`server/src/service/dashboard_view.rs` 在原有锁顺序下采集在线 `Arc<Control>` 和不与在线 ID 重复的 `Arc<OfflineClientRecord>`。离开作用域后才读取重连统计、隧道、健康与指标。管理端看到的是采集时的成员集合，而非所有字段在同一时刻的事务快照。关闭或替换中的实例可能仍出现在正在生成的视图中，下一次查询刷新。`server/src/service/mod.rs` 改为插入时为离线记录创建 Arc，避免在表锁内深拷贝隧道列表；被移除的记录由最后一个快照释放。

测试 `dashboard_releases_client_tables_before_reading_reconnects` 用重连历史锁暂停查询，验证两个表可访问，且记录替换不会改变已采集的成员。原实现失败（online table held），修改后通过。未单独模拟会话详情阻塞或同 ID 并发替换，也未做性能基准。

`cargo test --offline --locked -p orbien-server --no-fail-fast -- --test-threads=1`：基线 319 通过、7 失败；修改后 320 通过、7 失败。相同的 `tunnel::ingress_test::udp_forward_*` 用例均报告 `PermissionDenied`（OS 1）。两处 Rust 文件格式检查和 `git diff --check` 通过。

## P2-03 会话注册中心独立化

以上清点描述基线。现在 `Service.sessions` 持有 `service/session_registry.rs` 中的 `SessionRegistry`，在线、离线两张表和过期淘汰逻辑由它私有管理。`Service` 仍负责会话运行与关闭、重连历史、指标和管理命令。管理视图调用 `snapshot()`，只需在线引用的操作调用 `online_snapshot()`；单个查询走 `get()`，主动移除走 `take()`。

`install` 返回被替换实例，由调用者在锁外关闭；`retire` 只在当前实例未被替换时允许后续离线记录写入。两张表仍分步更新，不承诺跨表事务。迟到的同 ID 离线记录由视图快照过滤，在线优先。

新增同 ID 替换后旧对象退出、迟到离线记录去重及排序两项测试。持锁测试改用单次轮询 `install`，不再访问表内部。四项 `service::tests` 均通过。完整服务端串行测试 322 通过、7 失败；失败清单与 P2-01 基线一致，均为 UDP 测试的 `PermissionDenied`。修改文件格式及 Git 差异检查通过。

## P2-04 启动配置与重载状态分离

`Service.cfg` 保留启动时的配置；新增 `service/runtime_config.rs` 管理最近一次成功接受的配置、运行时策略和管理端 API Key 存储。原有 `Service` 查询和重载入口不变。网关和会话继续共享策略引用。只有重载流程读取比较基线，因此用 `Mutex<ServerConfig>` 同时保护基线并串行化重载，替代原来的两把锁。校验仍调用 `Service::prepare_config`。两个运行时存储按原顺序分别更新，不提供跨存储事务快照。

`requires_restart` 表示本次相对最近成功基线的差异，不是相对进程启动配置的所有未生效设置。新增回归覆盖修改监听地址、无效候选、重复提交成功配置，确认失败不推进基线、启动配置不变。重载测试 17/17 通过；完整服务端测试 323 通过、7 个原有 UDP 权限错误，失败名称与 P2 基线记录一致。修改模块格式及 Git 差异检查通过。

## P2-05 指标读取与管理视图转换

`metrics/traits.rs` 新增只读 `MetricsReader`，仅提供服务端和按名称查询的隧道快照。`service/dashboard_view.rs` 保留 `Service::dashboard_snapshot()` 入口，内部通过只读接口构建视图。每次查询仍为独立采样，不提供跨指标一致时间点保证。

`tunnel_info` 统一转换在线与离线行。累计流量和累计连接按隧道名保留；同名隧道重新上线后，旧行仍为离线，不展示当前连接、今日流量和启动时间。缺失指标时保留状态，计数置零。移除了逐客户端暂存隧道列表，不改变最终排序和 API 字段。

两个新增测试覆盖同名复用及指标缺失。服务端串行回归 325 通过、7 失败，仍为基线中的 UDP `PermissionDenied` 用例。三个本轮修改文件通过 rustfmt 检查，`git diff --check` 通过。

## P2-06 联合验收

对照提交 `237d39e`，本轮审阅范围为服务端 7 个 Rust 文件及本报告。`service/mod.rs` 从 858 行降到 754 行；含新增的 `runtime_config.rs`，7 个文件合计从 2478 行增至 2719 行（含测试和注释）。配置变更列表比较逻辑与基线逐段比对一致。服务端增加 6 项回归测试，均通过。

| 检查 | 验收结果 |
|---|---|
| 两包 debug 构建 | 通过，使用 Cargo.lock、离线依赖和 `CARGO_PROFILE_DEV_DEBUG=0` |
| `cargo test --offline --locked -p orbien-client -p orbien-server --no-fail-fast -- --test-threads=1` | 404 通过、9 失败，命令非零退出。客户端 79/81，服务端 325/332；使用 `CARGO_PROFILE_TEST_DEBUG=0`。 |
| `BIN_DIR=$PWD/target/debug bash tests/e2e/01-tcp.sh` | 使用独立临时 RUN_DIR，本地双端 TCP 回显 13、4096、8192 字节均通过。 |
| 双包 `cargo clippy --offline --locked --all-targets --no-deps` | 完成；将两个包分别用 `-p` 选中。与干净基线比较，7 条源码警告的位置和内容一致，另有原有 openssl 清单警告。 |
| Rustfmt | P2 的 7 个文件通过；双包 `cargo fmt --check` 仍非零退出。基线 36 个文件有差异，现剩 35 个，均不在 P2 修改范围。 |
| Git 差异检查 | `git diff --check` 通过。 |

失败清单与此前基线一致。客户端 `p2p_udp_integration` 的 `tcp_streams_reach_backend_concurrently` 及 `udp_datagrams_exact_and_boundaries_preserved` 仍为握手读取超时。服务端 `tunnel::ingress_test::udp_forward_*` 的 7 个用例仍为 `PermissionDenied`。未跳过这些测试；不能据此认定这些路径已通过验收。未执行整个工作区测试、全套 E2E 或性能基准。
