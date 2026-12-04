# YG VPN Helper (`yg-tunnel`)

`yg-tunnel` 是 YG VPN 内置的轻量 Go 辅助程序（仅依赖 Go 标准库与 `golang.org/x/sys`），负责两类核心辅助能力，核心代理与分流由同目录内打包的独立 `yg-mihomo` 完成：

1. **`relay-bridge`**：通过标准输入接收单行 JSON 配置，在本地建立回环 UDP 桥接，供 `yg-mihomo` 的 WireGuard 出站使用：
   - `mode: "ssh"`：通过 `/usr/bin/ssh` 拉起受限账号的远端 UDP 中继（防注入参数校验、支持多地区节点配置 `Relay/<nodeID>/relay.json`）。
   - `mode: "udp-pin"`：将 WireGuard 流量固定在指定本机 UDP 源端口并转发至远端端点（支持 IPv4 / IPv6）。
2. **`helper-daemon`**：作为按需安装的受限 root LaunchDaemon（`/Library/PrivilegedHelperTools/com.winjay.personalvpn.helper`）运行，通过 `/var/run/com.winjay.personalvpn.helper.sock` 接受主程序请求：
   - 仅放行校验通过的 `YG VPN.app` 调用方（`LOCAL_PEERPID` / `LOCAL_PEERCRED` / 路径防符号链接逃逸校验）。
   - 支持 `ping`、`status`、`start`、`stop`、`set-system-proxy`、`clear-system-proxy`，内置调用进程存活看门狗（主程序崩溃时自动停止 `yg-mihomo` 并清理系统代理）。

## 构建与测试

```sh
cd outputs/PersonalVPN/ProxyEngine
GOWORK=off go test -mod=readonly -v ./...
CGO_ENABLED=0 GOWORK=off go build -mod=readonly -trimpath -ldflags="-s -w" -o /tmp/yg-tunnel .
```

Xcode 构建阶段由 `build-macos.sh` 自动编译 `yg-tunnel`、打包去 `setuid` 的 `yg-mihomo` 与离线 `GeoData` 资源。
