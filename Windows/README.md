# 意构加速（YG VPN）for Windows

Windows 10/11 客户端，对外品牌名为「意构加速」（为保证旧版本就地升级与卸载兼容，安装包文件名、安装目录 `Program Files\YG VPN`、主程序 `YG-VPN.exe`、服务名 `YGVPN-TUN` 与注册表标识沿用 `YG VPN` / `YG-VPN`）。Intel 和 AMD 电脑使用 `dist/YG-VPN-Windows-amd64-Setup.exe`，Windows on Arm 使用 `dist/YG-VPN-Windows-arm64-Setup.exe`。安装后从开始菜单打开应用。桌面窗口和托盘以普通用户身份运行，安装与 TUN 服务启动会触发 Windows 授权。

## 首次连接

1. 在「账号」登录并同步分配给本设备的线路（默认控制面优先连接 `https://vpn.zelya.ai`，网络异常时自动回退至 `https://yg-vpn.juvymark1.workers.dev`），或在「节点库」导入本设备的 WireGuard `.conf`、YG `.ygnode` 或 Clash YAML。Windows 单独生成设备标识和 WireGuard 密钥。安装包不携带仓库中带私钥的预置配置。
2. 在「概览」选择线路后连接。默认提供回环混合代理 `127.0.0.1:7897`。应用可以单独配置这个地址，也可在「概览」或「设置」打开「系统代理」为采用 Windows 系统代理的应用配置同一端口。
3. 需要系统级网络接管时，在「概览」或「设置」授权 TUN 服务并启用 TUN。切换线路后可以用「代理与诊断」检查延迟、出口 IP、收发字节和代理组。「断开」会释放意构加速建立的连接并按所有权记录恢复 Windows 代理设置。

SSH 中继需要与节点匹配的设备私钥与主机公钥，并需要 Windows OpenSSH 客户端。远程订阅的可用性取决于其上游，账号同步、节点实际可达性及流量上报需要目标机器验证。

## 功能与源码

| 使用场景 | Windows 实现 |
| --- | --- |
| 节点、订阅与规则 | 单节点与整份订阅导入、批量提取本地节点、远程刷新、改名、导出、导入独立规则快照、内置 GeoData、AI 规则与自定义规则。见 `profiles/`、`library.go`、`preview.go`。 |
| 连接、分流与诊断 | 独立 Mihomo 核心、WireGuard、SSH 中继、UDP 端口固定、局部与全局代理、TUN、代理组选择和测速、运行规则和 provider、流量统计、脱敏诊断。见 `engine/`。 |
| 账号与设备 | 登录、令牌刷新、主控双域名回退（优先 `https://vpn.zelya.ai`，备用 `https://yg-vpn.juvymark1.workers.dev`）、同步线路、资料、头像、改密、设备吊销、退出及按设备和节点上报流量。会话与节点库使用 Windows DPAPI 保护。见 `account/`。 |
| Windows 桌面 | 托盘连接与退出、单实例唤起、文件打开方式、开机启动、记忆上次连接、意外退出后的代理恢复、连接恢复、以及整合在「设置」中的界面外观（主题、配色与选中项文字）。见 `platform/`、`desktop.go`、`ui/`。 |
| 发布与更新 | 独立的 amd64 和 arm64 安装器、受保护的安装目录、卸载与升级。Windows 更新使用单独的清单与包名，优先从 `https://vpn.zelya.ai` 下载并在传输异常时回退至 `https://yg-vpn.juvymark1.workers.dev`。见 `packaging/`。 |

界面只访问本机随机端口，操作需要每次启动单独生成的会话令牌。TUN 通过以服务方式运行的同一主程序启动。特权端只接收受到约束的转发参数，节点凭据由普通用户侧的核心处理。

Windows 使用控制面现有的设备登录分支，单独上报 Windows 版本。现有 Worker 的设备登录审计将该分支标记为 `macos`。设备密钥、用户登录会话和流量按设备区分。

## 1.0.12 配置兼容范围

- 内置 WireGuard 单节点接受一个 Peer。含多个 Peer 的 wg-quick 文件会提示格式限制。
- TUN 可以按进程、源地址和源端口分流。每份配置上限为 64 个入站条件和 64 种非空匹配组合。依赖原始源地址的 GeoIP、ASN 或 RULE-SET 修饰符，以及动态 classical 规则源中的源地址、端口或进程条件，超出本版 TUN 的处理范围。首次连接会指出不兼容的条件，已有动态规则刷新失败时继续使用上次通过校验的规则。
- Windows 安装器为本地未签名构建。两个架构的安装包、验收脚本 `accept-windows.ps1` 和 `SHA256SUMS.txt` 均输出到 `Windows/dist/`。Windows 端的 UAC、Wintun、DPAPI、安装、升级与卸载需要在对应架构的 Windows 环境中验收。

## 本地构建和验证

在仓库根目录执行。发布脚本从仓库只读复制使用许可、品牌与 GeoData 资源，下载的工具、模块缓存与成品均留在 `Windows/` 内。

```sh
python3 Windows/packaging/release.py prepare
GOMAXPROCS=2 python3 Windows/packaging/release.py package --version 1.0.12

(cd Windows && GOWORK=off GOMAXPROCS=2 go test -p 1 ./...)
node --test Windows/ui/tests/*.mjs Windows/engine/*.test.mjs Windows/account/*.test.mjs
```

本机已获取项目指定的 macOS Mihomo 时，可额外检查实际代理转发。测试用独立临时目录、随机回环端口和本地 HTTP 服务。

```sh
(cd Windows && YG_VERIFY_CORE="$PWD/../Vendor/Mihomo/yg-mihomo" GOWORK=off GOMAXPROCS=2 go test -p 1 -run '^TestCoreLoopback$' -v .)
```

向 R2 发布 Windows 更新包前，务必先在当前命令中清理代理环境变量（`unset HTTP_PROXY HTTPS_PROXY http_proxy https_proxy ALL_PROXY all_proxy`）再调用 `wrangler`。安装器编译成功与 Windows 系统验收分别记录；首次发布前，在干净的 Windows 测试机运行 `packaging/accept-windows.ps1`，验证对应架构的安装、连接、代理恢复及卸载。打包依赖、升级、R2 发布顺序与系统验收命令见 [打包说明](packaging/README.md)。
