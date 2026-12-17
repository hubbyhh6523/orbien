# Orbien 架构与调用链

基线：`f0beffa`，Workspace 0.2.0。静态阅读 Rust 主链路及界面接入点；未运行服务或验证 Java 互通。行号相对于仓库根目录下的文件。

## 1. 部署与依赖

Orbien 的常规中继路径是反向隧道：客户端主动向服务端建流，访问者连接服务端暴露的入口。客户端与服务端之间的连接由客户端发起，但业务字节可以双向传输。

```mermaid
flowchart LR
  V[访问者] <--> G[服务端端口或共享网关]
  G <--> D[会话数据流池分配的流]
  D <--> T[客户端 TunnelManager]
  T <--> L[本地服务]
  C[客户端 Control] <-->|注册、心跳、申请数据流| S[服务端 Control]
  S --> G
  S --> D
  UI[Vue 管理端] --> API[Dashboard API]
  API --> SV[Service]
  SV --> S
  Desktop[桌面端] --> H[ClientHandle]
  H --> C
```

图中箭头表示逻辑关系，不代表每个节点都是独立进程。`core` 是双方链接的 Rust 库，不是中间服务。`core/src/msg/codec.rs:75–76,114–115` 定义消息帧：1 字节类型、4 字节小端长度、JSON 消息体。该格式用于协议消息，不意味着 TCP 业务字节也逐包编码为 JSON。

| 边界 | 职责与源码入口 |
|---|---|
| 服务端进程 | `server/src/main.rs:76` 启动 Service；`server/src/service/mod.rs:287–365` 以 Arc 共享实例，用 JoinSet 运行 TCP/WebSocket、可选 QUIC/KCP、HTTP(S) 网关和 Dashboard 等任务。客户端接入端口与访问者业务入口职责不同。 |
| 服务端会话 | `server/src/service/session_registry.rs` 管理会话索引；`server/src/control/session/mod.rs:851,1032` 负责单会话消息循环和关闭。注册和数据池分别在同目录的 `register.rs`、`data_pool.rs`。 |
| Rust 客户端 | `client/src/service.rs:88–195` 管理重试生命周期；`client/src/control/session.rs:273` 启动单次会话；`client/src/tunnel/manager.rs:283` 接管业务流。 |
| 桌面端 | `desktop/src/runtime.rs:18–46` 通过进程内共享 ClientHandle 启停 Rust 客户端，不依赖 Dashboard 来转发数据。 |
| Web 管理端 | `server-ui/src/api/client.ts:64–108` 调用 `/api/v1` 查询状态、客户端和重连记录等；`server/src/service/mod.rs:664–745` 提供会话操作及隧道推送。 |
| Java 客户端 | `client-java/orbien-client/src/main/java/io/github/lxien/orbien/client/` 下有独立的 `msg/MsgCodec.java`、`netty/ControlHandler.java` 和 `netty/DataConnFactory.java`。不属于 Cargo 工作区，需单独验证协议版本。 |

## 2. 连接、会话和隧道不是一一对应

- **物理连接**：`client/src/connector.rs:98–187` 按协议选择连接器。TCP、WebSocket、KCP 可启用 Yamux；QUIC 自带多流。物理连接复用时，多条逻辑流可能同时受一次断线影响。
- **逻辑流**：服务端在 `server/src/service/ingress.rs:403–454` 处理 Hello 和 Challenge，随后按 Login 或 NewDataConn 分流。新建数据流并不等于重新登录客户端。
- **会话**：控制流承载心跳、注册和调度，关联多条隧道及可用数据流。隧道是可重复使用的转发定义，不是一次访问。
- **入口**：`server/src/control/session/register.rs:245–273` 按协议分派到 TCP、TCPMUX、HTTP、HTTPS、UDP。TCPMUX 是业务入口类型，区别于传输层的 `tcp_mux` 复用选项。

## 3. 一次 TCP 访问的完整路径

```mermaid
sequenceDiagram
  participant V as 访问者
  participant S as 服务端
  participant C as Rust 客户端
  participant L as 本地服务
  C->>S: Hello（控制流）
  S->>C: Challenge
  C->>S: Login
  S->>C: LoginResp
  C->>S: NewTunnel
  S->>C: NewTunnelResp
  V->>S: 连接已注册入口
  opt 没有可用流且需发起新请求
    S->>C: ReqDataConn（控制流）
    C->>S: Hello（新数据流）
    S->>C: Challenge
    C->>S: NewDataConn
  end
  S->>C: StartDataConn（选中的数据流）
  C->>L: 连接本地目标
  V-->>S: 双向字节
  S-->>C: 数据流
  C-->>L: 双向字节
```

1. **注册**：`client/src/control/session.rs:379–382,702` 登录并注册配置中的隧道。服务端 `control/session/mod.rs:954` 分派，`register.rs:96–181` 处理并回执。注册成功不代表本地目标已建立连接。
2. **分配**：`server/src/tunnel/tcp.rs:299–326` 先取流，再发送启动消息，最后双向复制并记录指标。`server/src/control/session/data_pool.rs:89–137,247–315` 支持入池、取流、补充和启动。已有空闲流时不必等一次新的建流往返；补池也可能发生在访问之前。
3. **绑定目标**：`client/src/control/session.rs:1180,1437–1480` 处理请求并等待 StartDataConn。`client/src/tunnel/manager.rs:283,316,453` 根据隧道找到本地处理路径，普通 TCP 路径才在这里拨号。UDP 有单独处理入口（398 行）。
4. **其他路径**：HTTP(S) 使用共享网关，见 `server/src/tunnel/gw.rs`。P2P 协商另见 `server/src/service/mod.rs:750–807` 和 `client/src/control/session.rs:1542`；上图不描述直连流量。

## 4. 生命周期与定位顺序

客户端心跳和超时检测在 `client/src/control/session.rs:1360,1388`，单次会话结束后由外层 Service 判断是否退避重试。配置变更另走 `apply_watch_op`（742 行），服务端推送走 `apply_push`（976 行）。因此排查运行状态时应区分文件配置、会话已接受的定义和当前实际入口。

| 现象 | 优先核对的边界 |
|---|---|
| 客户端在线，入口不可用 | NewTunnelResp 是否成功、协议注册分支是否建立了对应监听或网关路由。 |
| 入口已接受连接，首字节慢 | 分开测量等待数据流、StartDataConn 到本地拨号完成、目标服务响应三个阶段。 |
| 多条隧道同时中断 | 先对照会话重连事件和底层复用连接，再检查各自本地服务。 |

建议优先用 `data_pool.rs:399–618` 的池过期、等待上限、去重和恢复测试，以及 `register.rs:757–867` 的替换失败及恢复测试验证生命周期假设。以上是源码中已有的测试入口，不是本次执行结果。

## 重构后定位

首轮拆分将心跳发送、超时检测和配置计算移至 `client/src/control/session/heartbeat.rs`。任务启动与取消仍由父模块管理。正文行号保留原基线。

第二轮将 `Control::reader_loop` 移至 `client/src/control/session/dispatcher.rs`。父模块负责会话生命周期，子模块负责读取和分派；保留原有任务调度。两次迁移的五个方法去掉新增的 `pub(super)` 后与基线一致。

验证：`cargo test --offline --locked -p orbien-client --no-fail-fast -- --test-threads=1` 共 79 通过、2 失败。默认并行和串行均在 `client/tests/p2p_udp_integration.rs:70` 出现 P2P 握手读取超时。在 `git archive f0beffa` 导出的干净基线上串行复测该集成套件，同样 2 通过、2 超时，失败用例和位置一致，根因未定。

第三轮将启动注册、发送并等待回执、隧道消息构造移至 `client/src/control/session/registration.rs`。四个函数除可见性外与基线一致。客户端串行复测 79 通过，仍仅上述两项失败。

### P1-04 动态配置同步

`client/src/control/session/config_sync.rs` 接收 `dispatcher.rs` 分派的 `apply_watch_op`，负责新增、删除、修改、结果反馈及修改后的健康检查协调。仅入口对父模块可见；服务端推送仍留在 `session.rs`。六个方法除入口可见性外与 `f0beffa` 一致。会话模块格式检查、Git 差异检查通过。客户端串行测试 79 通过，仍有基线可复现的两项 P2P 握手超时。

### P1-05 数据连接管理

`client/src/control/session/data_conn.rs` 集中管理连接上限、准入计数、建立阶段的资源释放和 `handle_req_data_conn`。`dispatcher.rs` 保留任务调度、取消和任务结束时的总数扣减。迁移的实现和四个单元测试除可见性外与 `f0beffa` 一致。四项均通过；客户端共 79 通过、2 项基线 P2P 超时。

### P1-06 会话生命周期收敛与 P1 验收

`client/src/control/session.rs` 保留 `Control` 状态、登录、启动、任务编排、关闭及公共辅助函数。`session/probes.rs` 管理健康探测任务；`session/push.rs` 管理服务端推送及校验；`session/p2p_session.rs` 管理 P2P 会话协调和取消。各子模块仍共享 `Control`，并非独立运行的服务。

基线 `f0beffa` 主文件 2747 行，现为 673 行（减少 75.5%）。计入 8 个子模块共 2803 行，净增 56 行，均含测试和注释。忽略新增 `pub(super)` 后，逐段文本检查在拆分后的模块中找到基线匹配的全部 62 个函数块。会话模块 rustfmt 和 git diff --check 通过。

客户端串行回归：73 项单元测试、6 项集成测试通过。`client/tests/p2p_udp_integration.rs:70` 的 `tcp_streams_reach_backend_concurrently` 与 `udp_datagrams_exact_and_boundaries_preserved` 仍超时，基线可复现。未执行工作区全量测试。
