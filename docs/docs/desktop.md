---
sidebar_position: 5
sidebar_label: 桌面客户端
title: 桌面客户端
---

# 桌面客户端

## 配置文件

桌面端默认把配置放在平台标准配置目录，永不写到启动目录：

| 平台 | 默认位置 |
|---|---|
| Windows | `%APPDATA%\orbien\orbien.toml` |
| macOS | `~/Library/Application Support/com.orbien.desktop/orbien.toml` |
| Linux | `$XDG_CONFIG_HOME/orbien/orbien.toml`（未设时 `~/.config/orbien/orbien.toml`） |

配置文件里有登录 token 与隧道密码，保存时按仅属主可读写入：Unix 下文件 0600、
新建的配置目录 0700，原子写（临时文件 + rename）；Windows 下文件位于 `%APPDATA%`
用户目录内，继承的 ACL 本就只有本用户（及 SYSTEM/管理员）可读。UI 里的 token 与
密码字段以遮罩显示。

旧版本在 Windows 上会把配置写到启动目录下的 `.config\orbien\orbien.toml`
（`HOME` 未设置时的回落）；升级后首次启动会自动把旧位置的配置（连同 session
sidecar 文件）迁移到新位置，迁移失败时继续使用旧位置，不会丢配置。

## 安装问题

### macOS 无法打开或提示已损坏


![desktop_mac_1.png](_img/desktop_mac_1.png)

下载的 `.app` / `.dmg` 可能被系统隔离，若无法打开，或提示应用已损坏，在终端执行：

```shell
xattr -cr "/Applications/Orbien Desktop.app"
open "/Applications/Orbien Desktop.app"
```

若安装路径不同，将上面路径换成实际 `.app` 位置后再执行。
