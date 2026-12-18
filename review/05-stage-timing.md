# P4 分阶段耗时观测

沿用现有 `tracing` 日志，无新增监听器、依赖或 API。按需在服务端和客户端进程上设置 `RUST_LOG=orbien_timing=debug`。默认 info 过滤下不读取阶段计时器。事件为 `stage completed`，字段为固定阶段名 `stage` 与单调时钟耗时 `elapsed_us`（微秒），不追加会话 ID、端点、消息体等高基数字段。启用后每次完成会产生一行，建议短时采样。

| 阶段 | 位置 | 边界 |
|---|---|---|
| `pool_acquire` | `server/src/control/session/data_pool.rs` | 申请数据流到取流函数返回，含池命中处理、补池调度或等待 |
| `start_data_write` | 同上 | StartDataConn 编码、写入及刷新，不含对端处理 |
| `local_dial` | `client/src/tunnel/manager.rs` | 普通流向本地服务拨号；不代表首字节响应 |
| `dashboard_members` | `server/src/service/dashboard_view.rs` | 读取在线和离线成员快照，含等待表锁 |
| `dashboard_total` | 同上 | 构造管理视图，包含上一阶段，不含 HTTP 序列化和发送 |

`core/src/timing.rs` 透传原始返回值，正常返回和 `Err` 均计时，取消的 Future 不生成完成记录。完成事件本身不表示成功。没有逐请求关联 ID，不应直接相加推算跨进程端到端延迟。

## 本地验证

Debug 构建下执行 `tests/e2e/01-tcp.sh` 和 `tests/e2e/06-dashboard.sh`，两者均通过。日志解析分别取得 4 次取流、4 次启动写入、4 次本地拨号和各 2 次管理视图成员与整体事件。仅验证计时可用，不作吞吐量、分位数或优化收益结论。

以 `RUST_LOG=info` 复测 HTTP、HTTPS 回显，两者均通过，HTTP 测试日志中阶段事件数为 0。

### 离线汇总

```bash
python3 scripts/summarize-timing.py server.log client.log
# 或将一段文本日志通过标准输入传入
```

输入为 tracing 文本格式，可含 ANSI 颜色。汇总按阶段计算样本数、P50（中位数，偶数样本取中间两项的均值）、最近秩 P95 和 P99，单位为微秒。脚本保留匹配样本用于排序，适用于有限时间窗口；无匹配时非零退出。用 1–20 的合成样本验证中位数 10.5、P95 为 19、P99 为 20，并用上述两次联调日志验证 5 类共 16 条事件。
