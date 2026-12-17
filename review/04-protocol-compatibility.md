# P3-01 Rust / Java 控制帧共享样例

基线 `bdfa4c3`。`tests/protocol/control-frames.json` 是两端共读的输入与预期输出，不由某一端自动生成。`type` 是单字节类型，`message` 是解码后的变体或类名，`body` 是输入，`expected` 是重新编码后的 JSON。按 JSON 值比较，不依赖字段顺序。测试检查类型、四字节小端长度、UTF-8 字节数、默认字段和忽略未知字段。Java 使用 Netty EmbeddedChannel 将帧分成不完整头、剩余头和消息体三段。

| 消息 | 样例数 | 验证结果 |
|---|---:|---|
| Ping | 1 | 默认实例编码为空对象。Java 使用 NON_DEFAULT；显式非默认字段仍会发送，不代表运行中的 Java 心跳字节与 Rust 一致。 |
| Pong | 2 | Java 补齐 error，空值和非空错误均可往返。 |
| NewTunnelResp | 2 | Java 保留 request_id，空时省略；缺失地址和错误按空字符串补齐。 |
| KickOut | 1 | 非 ASCII 原因保留，未知字段忽略。 |

## 复测

仓库根目录：

```bash
cargo test --locked -p orbien-core --test control_frames
cargo test --locked -p orbien-core --lib msg::
# Maven 可用且项目依赖可解析时的模块测试入口（本轮未执行 Maven）：
mvn -f client-java/orbien-client/pom.xml -Dtest=ControlFramesTest test
```

本轮 Rust 共享测试 1 项（6 组样例）通过，原有消息单测 23/23 通过。Java 直接用临时 JDK 17、Netty 4.1.119.Final、Jackson 2.18.3、JUnit 4.13.2 和 Hamcrest 1.3 编译消息类、帧编解码器和测试，在 `client-java/orbien-client` 目录用 JUnitCore 执行。修改前 2/6 通过，修改后 6/6 通过。未验证 POM 指定的定制 jackson-core 版本和完整 Maven 构建。

## 边界

本批仅验证上述离线样例，不是两端进程互通测试。Java MsgType 的消息集合少于 Rust，完整连接流程、其余消息、长度限制及版本协商不在本批验收范围。不要据此推断 Java 客户端可直接与当前 Rust 服务端互通。

## P3-02 消息支持矩阵

见 [完整矩阵](04-message-matrix.md)。在仓库根目录执行 `python3 scripts/check-protocol.py` 检查当前清单；有意更改协议或样例后用 `--write` 重新生成并审阅差异。脚本针对当前源码写法做静态提取，不是通用语法解析器。

- Rust `core/src/msg/types.rs` 的 22 种消息均有编解码分支。Java `MsgType.java` 和 `MsgCodec.java` 定义并解码 10 类，共有类型字节全部一致。4 类字段名集合相同（NewTunnelResp、ReqDataConn、Pong、KickOut），6 类有差异。字段名相同不代表类型、默认值及语义兼容。Java `ControlHandler.java:52–56` 对 Pong 只记录接收事件，不使用 error。
- `server/src/service/ingress.rs:409–445` 要求新流先进行 Hello / Challenge 交互。当前 Java 消息集合中没有这两种消息，因此不能按当前 Rust 服务端要求完成该流程。此结论来自源码对照，不是联调结果。
- `core/src/msg/codec.rs` 和 Java `MsgFrameDecoder.java` 使用相同的 5 字节帧头，但消息体长度限制不同。共享样例只覆盖 4 类消息，不验证边界值。

## P3-03 缺省值、空值与未知字段

在上述 6 组样例基础上新增 9 组，现共 15 组、5 种消息。Rust 的 `shared_control_frames` 和 Java JUnitCore 的 15 个参数化用例均通过。**通过表示符合各自已记录的预期，不表示 15 组完全兼容。**

| 预期分类 | 数量 | 行为 |
|---|---:|---|
| 共用 `expected` | 11 | 覆盖缺失值、空字符串、忽略未知扩展字段、空 `request_id` 被省略等。 |
| `rust_extra` | 2 | NewTunnel 中缺失 `domains` 和显式 `[]` 都得到空数组。Rust 另输出 10 个默认字段，包括空数组、空映射和数字默认值；Java 只输出共有字段。 |
| `rust_reject` | 2 | `Pong.error: null` 和 `NewTunnelResp.request_id: null` 在 Rust 触发 JSON 解码错误，Java 接受并分别保留 null 或省略该字段。缺失字段和显式 null 不能互换。 |

`expected` 始终为 Java 完整输出；Rust 对额外字段做无重复键合并后比较完整 JSON，拒绝样例只接受 `MessageReadError::Json`。本阶段不更改生产端序列化策略。矩阵脚本同时检查样例键与差异标记。

## P3-04 Unicode、数值与时间戳

新增 14 组离线样例，合计 29 组、6 类消息。Rust `shared_control_frames` 遍历全部样例通过；Java 17 直接执行 JUnitCore，29/29 通过。输出相同 16 组，两端字段集合不同 6 组，Rust 额外输出字段 5 组，Rust 拒绝但 Java 接受 2 组。未修改生产代码。

- 5 组 `KickOut`：多语言、非 BMP 字符和 Emoji 序列、组合与预组字符、引号及控制字符、86 个汉字。最后一组 UTF-8 文本已达 258 字节，用于检验长度字段跨越单字节范围。比较解码后的字符串，不要求 JSON 转义形式完全相同。
- 6 组 `Login`：Java `long` 与 Rust `i64` 以及 Java `int` 与 Rust `i32` 边界，含 2038 年界线后的 Unix 秒和 `2^53+1`。`rust_expected` 为 Rust 完整输出，独立于 Java `expected`；检查脚本要求两端预期中的时间和计数字段与输入一致。两端生产端均按 Unix 秒取值，离线编解码不换算时间单位。极值仅表示类型可表示，不代表业务接受这些值，也未测试登录交互。
- 3 组 `NewTunnel`：`bandwidth` 为 0.125、0.1、12345.6789012345。Rust 在 JSON 数值语义下保留这些值；Java 未定义该字段，往返后省略。不能据此证明跨语言浮点精度一致或十进制无损。

## P3-05 自动化入口与 CI

在仓库根目录执行：

```bash
scripts/test-protocol.sh --standalone  # 与 GitHub Actions 相同的独立编解码测试
scripts/test-protocol.sh               # 项目 Maven 模式，要求定制依赖可用
```

两种入口都先检查矩阵是否与源码及样例一致，再用 `cargo test --locked -p orbien-core --test control_frames` 运行 Rust 测试，最后运行相同的 Java `ControlFramesTest`。任一步失败会非零退出，不自动更新矩阵或降级依赖。预期差异由样例明确声明，除此以外的输出变化会触发断言失败。

独立模式使用 Bash、Python 3.10+、Cargo、JDK 17、curl 和 sha256sum。首次从 Maven Central 下载 `tests/protocol/java.sha256` 指定的公开测试 JAR，缓存于 `${XDG_CACHE_HOME:-$HOME/.cache}/orbien/protocol`，每次复核摘要。仅编译消息模型和 Netty 帧编解码器，不生成生产包，不修改 Maven 依赖版本。更新依赖时应独立核对版本和摘要。

`.github/workflows/protocol.yml` 在 main 推送、目标为 main 的拉取请求或手动触发时运行独立模式。已本地验证 Bash 语法、YAML 结构、冷缓存及热缓存执行（Rust 遍历 29 组、Java 29/29），临时副本中修改矩阵会在第一步失败。远程 Actions 尚未执行。

父 POM 原有两个同 URL 的 repositories 节点，Maven 3.9.11 解析时报重复标签；已删除第二个重复节点。重试进入依赖解析阶段，定制仓库的公开请求返回 HTTP 402，完整 Maven 模式未验收。独立模式通过不代表定制依赖或完整 Java 客户端互通通过。

## P3-06 验收

独立入口冷、热缓存及最终复测通过；共 29 组样例、6 类消息。Rust 原有 msg 单测 23/23 通过。矩阵中 Java 可解码 10/22 类；4 类同名字段集合相同，6 类不同。未覆盖的消息与连接流程不纳入通过结论。Maven 3.9.11 重试在导入 BOM 时读取定制仓库超时；远程工作流未执行。交付范围为离线契约和差异检测，不是完整互通认证。
