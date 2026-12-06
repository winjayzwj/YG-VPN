# YG VPN for macOS

原生 macOS 菜单栏 VPN 客户端（SwiftUI + AppKit + 独立开源 `mihomo` 核心 + 轻量 Go 辅助守护进程），面向多台自有 Mac 的极简一键连接、离线自动分流与多协议节点管理。

## 下载与安装（公司内部开箱即用）

本私有仓库的发版包已内置公司默认节点配置（`Japan 01`，含 `Hysteria2 / VLESS-Reality / WireGuard` 多协议回退），首次安装打开后自动载入，**无需手动导入即可直接点击连接**。

请前往本仓库右侧 **[Releases](https://github.com/winjayzwj/YG-VPN/releases)** 下载最新发版包（Apple Silicon / `arm64`）：

- `YG-VPN-macOS-arm64.dmg`：标准 macOS 安装镜像，双击后将 **YG VPN.app** 拖入「应用程序」文件夹即可开箱使用。
- `YG-VPN-macOS-arm64.app.zip`：解压即用的应用包副本（保留完整签名与权限）。
- `Japan 01.ygnode`：独立单文件节点配置包（同内置配置，方便单独重新导入或增量更新节点）。
- `SHA256SUMS.txt`：发版包完整性校验清单，可在终端运行 `shasum -a 256 -c SHA256SUMS.txt` 核对。

> - **首次打开**：当前发版包使用 `Apple Development` 签名；在未公证环境首次打开时，如遇系统拦截，请在「系统设置 → 隐私与安全性」点击「仍要打开」。
> - **多台 Mac 并发提示**：默认内置的 `Japan-01-Hy2-v6` / `Reality-v6` / `Reality-v4` 均支持多台公司 Mac 同时并发连接；若需要每台设备拥有独立互不干扰的 WireGuard 兜底 Peer，可使用 `outputs/PersonalVPN/Scripts/provision-node.sh issue-device` 按设备单独签发。

## 核心特性

- **原生 macOS 菜单栏体验**：单色 `Y` 菜单栏图标、紧凑控制中心浮窗与 6 项侧栏主窗口（概览 / 节点 / 分流 / 诊断 / 主题 / 设置），支持开机启动与外观跟随系统。
- **独立核心与离线自动分流**：内置开源 `yg-mihomo`（`v1.19.34`，GPL-3.0）与离线 `GeoData`（绕过大陆 + 局域网 + AI 应用优先），支持按需手动更新离线分流库（坏包自动回退内置兜底）、导入离线 Clash 规则快照与自定义规则。
- **统一 `.ygnode` 节点包与多协议回退**：同时支持标准 WireGuard `.conf` 与统一 `.ygnode` 单文件包（整合 WireGuard、可选 Hysteria2 / VLESS-Reality 附加协议与地区国旗，按文件顺序 `fallback`），可在节点菜单一键导出 `0600` 节点包供其他 Mac 导入。
- **安全端口策略与免密接管**：默认混合端口 `127.0.0.1:7890`（HTTP + SOCKS5），遇端口占用弹出三选提示（关闭占用并连接 / 修改端口预填空闲口 / 取消），绝不自动关闭 Clash Party；首次管理员授权安装受限后台服务后，系统代理与 TUN 模式永久免密，异常退出自动清理路由与代理。
- **脱敏诊断摘要**：诊断页「复制报告」自动打码私钥、密码、UUID 与本机用户名路径。

## 仓库结构

```text
outputs/PersonalVPN/
├── App/                  # SwiftUI / AppKit 界面与核心引擎控制
├── Shared/               # 主 App 与 NetworkExtension 共享模型（含 .ygnode 解析）
├── ProxyEngine/          # 轻量 Go 辅助程序 yg-tunnel（relay-bridge + helper-daemon）
├── Policy/               # 离线 Clash 规则只读提取适配器
├── Relay/                # 通用 SSH UDP 中继说明
├── Assets/               # 图标、离线 GeoData 与第三方许可声明
├── Vendor/               # WireGuardKit 上游依赖（Mihomo 二进制按需拉取）
├── Scripts/
│   ├── fetch-deps.sh     # 一键拉取内置 mihomo v1.19.34 核心
│   ├── release-macos.sh  # 一键测试、Release 编译、签名、打 DMG 验签与安装
│   ├── provision-node.sh # 离线生成新 VPS 初始化脚本与新 Mac .ygnode
│   └── test_*.{swift,sh} # 离线单元测试套件
└── PersonalVPN.xcodeproj
```

## 本地构建与发布

```sh
# 1. 首次 clone 后拉取内置 mihomo 核心（v1.19.34, darwin-arm64）
bash outputs/PersonalVPN/Scripts/fetch-deps.sh

# 2. 运行离线自测（Go + 脚本）
(cd outputs/PersonalVPN/ProxyEngine && GOWORK=off go test -mod=readonly ./...)
bash outputs/PersonalVPN/Scripts/test_scripts.sh

# 3. 一键 Release 编译、签名、打 DMG 验签并安装到 /Applications/YG VPN.app
bash outputs/PersonalVPN/Scripts/release-macos.sh --install
```

正式使用 `Developer ID Application` 证书对外分发时，可通过 `--sign-identity` 与 `--notarize-profile` 启用签名公证与装订。

## 第三方开源致谢

- [Mihomo](https://github.com/MetaCubeX/mihomo)（GPL-3.0）与 [meta-rules-dat](https://github.com/MetaCubeX/meta-rules-dat)
- [WireGuard Apple](https://github.com/WireGuard/wireguard-apple)（MIT）
- 完整许可声明见 [outputs/PersonalVPN/Assets/ThirdPartyNotices.txt](outputs/PersonalVPN/Assets/ThirdPartyNotices.txt)。
