---
sidebar_position: 4
sidebar_label: Docker 安装
title: Docker 安装
---

# Docker 安装

推荐在生产环境中使用 Docker 或 Docker Compose 方式部署 Orbien，便于管理生命周期与自动重启。

镜像托管于 GitHub Container Registry：
- 服务端：`ghcr.io/hubbyhh6523/orbien-server:latest`
- 客户端：`ghcr.io/hubbyhh6523/orbien:latest`

---

## 服务端

### 准备配置文件

创建 `orbien-server.toml`：

```toml
listen = "0.0.0.0:9527"

# 可选 通过域名路由
# httpGwPort = 80
# httpsGwPort = 443

# 可选：Token 鉴权
# [auth]
# token = "your-secret-token"

# 可选：Web 管理面板
[dashboard]
addr = "0.0.0.0"
port = 8020
user = "admin"
# 生成强口令：openssl rand -base64 24。切勿沿用示例值。
password = "CHANGE_ME_base64"
```

:::warning
`dashboard.addr` 需为 `0.0.0.0`，否则宿主机无法通过端口映射访问管理面板
:::

### 方式一：docker run

```shell
docker run -d \
  --name orbien-server \
  --restart unless-stopped \
  -p 9527:9527 \
  -p 8020:8020 \
  -v "$PWD/orbien-server.toml:/etc/orbien/orbien-server.toml:ro" \
  ghcr.io/hubbyhh6523/orbien-server:latest
```

若同时需要 HTTP/HTTPS 虚拟主机，追加端口映射：

```shell
  -p 80:80 \
  -p 443:443 \
```

### 方式二：Docker Compose

```yaml
# docker-compose.yaml
services:
  orbien-server:
    image: ghcr.io/hubbyhh6523/orbien-server:latest
    container_name: orbien-server
    restart: unless-stopped
    ports:
      - "9527:9527"
      - "8020:8020"
      # - "80:80"
      # - "443:443"
    volumes:
      - ./orbien-server.toml:/etc/orbien/orbien-server.toml:ro
```

```shell
docker compose up -d
```

<div id="env">

### 方式三：用环境变量注入配置

</div>

配置里写 <code>{'{{env.NAME}}'}</code>，用 `-e` 或 Compose `environment` 传入。语法见 [环境变量](./features/env.md)。

```toml
#orbien-server.toml
listen = "{{env.ORBIEN_LISTEN:0.0.0.0:9527}}"

[auth]
token = "{{env.ORBIEN_TOKEN}}"

[dashboard]
addr = "0.0.0.0"
port = 8020
user = "{{env.DASHBOARD_USER:admin}}"
# 无默认值：未设置 DASHBOARD_PASSWORD 时服务启动即报错，避免静默跑在弱口令上
password = "{{env.DASHBOARD_PASSWORD}}"
```

```yaml
# docker-compose.yaml
services:
  orbien-server:
    image: ghcr.io/hubbyhh6523/orbien-server:latest
    container_name: orbien-server
    restart: unless-stopped
    ports:
      - "9527:9527"
      - "8020:8020"
    environment:
      ORBIEN_TOKEN: ${ORBIEN_TOKEN}
      DASHBOARD_PASSWORD: ${DASHBOARD_PASSWORD}
    volumes:
      - ./orbien-server.toml:/etc/orbien/orbien-server.toml:ro
```

```shell
export ORBIEN_TOKEN=YOUR_TOKEN
export DASHBOARD_PASSWORD=change-me
docker compose up -d
```

:::warning
字符串字段必须给占位符加引号；变量未设置且没有默认值时进程会启动失败。桌面客户端（Orbien-Desktop）不要在配置里写 <code>{'{{env.}}'}</code>。
:::

---

## 客户端

### 准备配置文件

创建 `orbien.toml`：

```toml
server = "YOUR_SERVER_IP:9527"

# 若服务端开启了 Token 鉴权，需保持一致
# [auth]
# token = "your-secret-token"

[[tunnels]]
name = "mysql"
protocol = "tcp"
service = "127.0.0.1:3306"
remotePort = 9000
```

:::tip 容器内 127.0.0.1 的含义
容器内的 `127.0.0.1` 指向容器自身，**不是宿主机**。  
若要穿透宿主机上的服务，请将 `localIP` 改为宿主机 IP，或改用 **host 网络模式**（见下文）。
:::

### 方式一：docker run（桥接网络）

```shell
docker run -d \
  --name orbien \
  --restart unless-stopped \
  -v "$PWD/orbien.toml:/etc/orbien/orbien.toml:ro" \
  ghcr.io/hubbyhh6523/orbien:latest
```

### 方式一变体：host 网络模式
:::tip
容器内 `127.0.0.1` 是容器自己。若要穿透**宿主机**上的服务，把 `service` 改成宿主机 IP，或使用下方 host 网络
:::

使用 `--network host` 后，容器与宿主机共享网络栈，配置文件中可直接填写 `127.0.0.1` 访问宿主机本地服务：

```shell
docker run -d \
  --name orbien \
  --restart unless-stopped \
  --network host \
  -v "$PWD/orbien.toml:/etc/orbien/orbien.toml:ro" \
  ghcr.io/hubbyhh6523/orbien:latest
```

> ⚠️ host 网络模式仅在 Linux 上有效；macOS / Windows 的 Docker Desktop 不支持此模式。

### 方式二：Docker Compose

```yaml
# docker-compose.yaml
services:
  orbien:
    image: ghcr.io/hubbyhh6523/orbien:latest
    container_name: orbien
    restart: unless-stopped
    # 若需 host 网络，取消下行注释并删除 ports 配置
    # network_mode: host
    volumes:
      - ./orbien.toml:/etc/orbien/orbien.toml:ro
```

```shell
docker compose up -d
```

---

## 查看日志

```shell
# 实时查看服务端日志
docker logs -f orbien-server

# 实时查看客户端日志
docker logs -f orbien
```

## 监听器故障不再导致进程退出

服务端遇到 accept 失败（如文件描述符耗尽 EMFILE）时不再直接退出进程，
而是按 10ms 起步、指数退避（上限 1s）重试，同一监听器每 10 秒最多记录
一次；监听器自身异常退出会被记为错误。`restart: unless-stopped` 仍建议
保留，用于真正的致命错误；但不要再假定"监听器出问题进程就会退出重启"。
未登录连接的超时与数量上限见服务端配置 `[limits]`（默认登录超时 10 秒、
每 IP 最多 32 个未登录连接），详见严格配置检查文档。

## 非 root 运行、数据卷与健康检查

镜像默认以非 root 系统用户 `orbien` 运行。数据卷为 `/var/lib/orbien`
（服务端与客户端镜像都声明了该 `VOLUME`），需要落盘的数据请放这里，
例如 dashboard 的 passkey 存储：

```toml
[dashboard]
passkeyStorePath = "/var/lib/orbien/passkeys.json"
```

服务端未配置 `certFile`/`keyFile` 时会在配置文件旁生成自签名证书
（`<配置名>.generated-cert.pem` / `.generated-key.pem`），所以镜像里
`/etc/orbien` 目录属主是 `orbien`：单文件挂载配置（上面的示例）可直接写；
若把整个目录只读挂载进来，请改配 `certFile`/`keyFile`，或把目录改成
`orbien` 可写，否则服务端启动失败。

用命名卷持久化：`-v orbien-data:/var/lib/orbien`（Compose 里写
`volumes: - orbien-data:/var/lib/orbien` 并在顶层声明该卷）。
注意：从旧版（root 运行）升级时，如果已有数据目录是 root 属主，
非 root 进程可能写不进去，需要先把属主改给容器内的 `orbien` 用户
（或删除后让命名卷重新初始化）。

服务端镜像带 `HEALTHCHECK`（每 30 秒对控制端口 9527 建连探活），
`docker ps` / `docker inspect` 可看健康状态；客户端没有固定监听端口，
不设健康检查。这类「连上就断、不发数据」的空连接服务端只记 DEBUG，
默认级别下不会在 `docker logs` 里刷屏（`RUST_LOG=debug` 可见）；
发了数据再断、TLS 握手失败与鉴权失败仍记 WARN。服务端镜像不再
声明 `EXPOSE 8020`——dashboard 默认关闭，要用时在配置里打开并自行
`-p 8020:8020` 映射（上面的示例即如此）。

容器里开启 `[log]` 文件落盘时，`file` 必须写**绝对路径并指向数据卷**，
例如 `file = "/var/lib/orbien/logs/orbien-server.log"`（客户端同理）。
相对路径按配置文件目录解析，容器里配置在 `/etc/orbien`（通常是单文件
挂载），相对路径会写进容器层，容器重建即丢失，也不在数据卷的备份范围内。

非 root 进程绑定 80/443：Docker 默认
`net.ipv4.ip_unprivileged_port_start=0`，一般可以直接绑；
若你的环境改过这个 sysctl 导致绑定失败，给容器加
`--cap-add=NET_BIND_SERVICE`（Compose：`cap_add: [NET_BIND_SERVICE]`）。

## 验证镜像与发布产物

镜像用 cosign keyless 签名（Sigstore，无长期密钥），并带 GitHub
构建来源与 SBOM attestation。验证签名（以服务端镜像为例，
把 `<version>` 换成实际版本）：

```shell
cosign verify ghcr.io/hubbyhh6523/orbien-server:<version> \
  --certificate-identity-regexp 'https://github.com/hubbyhh6523/orbien/.github/workflows/release-docker.yml@.*' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
gh attestation verify oci://ghcr.io/hubbyhh6523/orbien-server:<version> \
  --repo hubbyhh6523/orbien
```

GitHub Release 的产物附带 `SHA256SUMS` 与 SPDX SBOM
（`orbien-sbom.spdx.json`），并有构建来源与 SBOM attestation：

```shell
sha256sum -c SHA256SUMS
gh attestation verify <下载的产物文件> --repo hubbyhh6523/orbien
```

`latest` 标签只在推送正式版 tag（非预发布）时更新；
手动触发的 workflow 不会动 `latest`。

## 升级镜像

```shell
docker compose pull && docker compose up -d
```

或使用 `docker run` 方式时：

```shell
docker stop orbien-server && docker rm orbien-server
docker pull ghcr.io/hubbyhh6523/orbien-server:latest
# 重新执行 docker run 命令
```
