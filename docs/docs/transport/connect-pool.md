---
sidebar_position: 2
sidebar_label: 连接池
title: 连接池
---

# 连接池

登录时预创建数据连接/流，降低新建连接延迟。客户端 `poolCount` 受服务端 `maxConnPool` 限制。

## 示例

服务端：

```toml
# orbien-server.toml
[transport]
maxConnPool = 5
```

客户端：

```toml
# orbien.toml
[transport]
poolCount = 3
```

实际生效数量为 `min(poolCount, maxConnPool)`。

## 客户端参数

| 参数                    | 必填 | 默认值 | 说明              |
|-----------------------|----|-----|-----------------|
| `transport.poolCount` | 否  | `1` | 登录时预创建的数据连接/流数量 |

## 服务端参数

| 参数                       | 必填 | 默认值 | 说明                                      |
|--------------------------|----|-----|-----------------------------------------|
| `transport.maxConnPool` | 否  | `5` | 限制客户端 `poolCount` 上限；配置为 `0` 时会自动变为 `5` |

`poolCount` 只是预创建的空闲连接数，不是并发上限：并发访客数由 yamux stream 上限（默认 256）与每 session 1024 条数据连接总量上限决定。同时建立中的数据连接上限为 `poolCount + 8`，超出的请求客户端会显式拒绝、服务端稍后重试，不会把连接池堵死。
