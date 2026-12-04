# YG VPN for macOS

YG VPN 是基于 SwiftUI + AppKit 与内置开源 `yg-mihomo` 的原生 macOS 菜单栏客户端，面向多台自有 Mac 的简洁一键连接与离线自动分流体验。

## 核心能力

- **原生菜单栏与主界面**：顶部单色 Y 图标、紧凑控制中心浮窗与 6 导航项主窗口（概览 / 节点 / 分流 / 诊断 / 主题 / 设置），支持开机启动（`SMAppService`）与外观跟随系统。
- **独立核心与离线自动分流**：随包内置独立开源 `yg-mihomo`（`v1.19.34`，GPL-3.0）及离线 `GeoData`（`geosite.dat` / `geoip.metadb` / `country.mmdb`），默认规则分流（绕过大陆与局域网 + AI 应用优先），支持按需手动更新离线分流库、导入离线 Clash 规则快照与自定义规则；若更新的 GeoData 启动异常会自动回退包内默认数据。
- **统一节点包（`.ygnode`）与多协议回退**：兼容传统 WireGuard `.conf` 与统一单文件 `.ygnode`（整合 WireGuard、可选 Hysteria2 / VLESS-Reality 附加协议与地区信息），支持在节点 `⋯` 菜单导出 `0600` 节点包供其他 Mac 导入；多协议节点按文件顺序组成 `fallback` 组（如 `Hy2-v6 → Reality-v6 → Reality-v4 → YG-WG`）。
- **端口冲突安全处理与免密接管**：默认混合端口 `127.0.0.1:7890`（支持 HTTP / SOCKS5），系统代理默认关闭且按用户操作记忆。端口被其他程序监听时弹出三选对话框（关闭占用并连接 / 修改端口预填空闲口 / 取消），绝不自动退出 Clash Party 主程序；首次管理员授权安装受限后台服务（`com.winjay.personalvpn.helper`）后，系统代理切换与 TUN 模式均永久免密，异常退出自动清理路由与系统代理。
- **脱敏诊断**：诊断页「复制报告」经 `YGDiagnosticsReport` 统一剥离私钥、密码、UUID 与本机用户名路径。

## 工程结构

- `App/`：SwiftUI / AppKit 原生界面与引擎控制（`MenuApp.swift`、`YGMihomoEngine.swift`、`YGRuleEngine.swift`、`YGTunHelper.swift`、`ClashControl.swift`、`YGDiagnosticsReport.swift`、`VPNNodes.swift`、`YGSettings.swift`、`VPNPanel.swift` 等）。
- `Shared/`：主 App 与 NetworkExtension 共享模型（`VPNProfile.swift`、`YGNodeBundle.swift` 与 WireGuard 配置解析）。
- `ProxyEngine/`：轻量 Go 辅助程序 `yg-tunnel`（仅依赖标准库与 `golang.org/x/sys`，提供 `relay-bridge` 与受限 root `helper-daemon`，详见 [ProxyEngine/README.md](ProxyEngine/README.md)）。
- `Vendor/Mihomo/` 与 `Assets/GeoData/`：随包内置 `yg-mihomo` 与离线分流数据，第三方许可见 [ThirdPartyNotices.txt](Assets/ThirdPartyNotices.txt)。
- `Scripts/`：发布、运维与离线自测脚本：
  - `Scripts/release-macos.sh`：一键执行 Go 单测 → Release `xcodebuild` → 去 SystemExtensions → 分层签名 → DMG 打包与挂载验签 → 可选公证（`--notarize-profile`）与覆盖安装（`--install`）。
  - `Scripts/provision-node.sh`：纯本地离线生成新 Ubuntu 24.04 VPS 初始化脚本（`server-init`）及新 Mac 独立 `.conf` / `.ygnode`（`issue-device`）。

## 构建、验证与安装

```sh
# 1. 运行 Go 辅助层与离线自测
cd outputs/PersonalVPN/ProxyEngine && GOWORK=off go test -mod=readonly ./...
cd ../../.. && bash outputs/PersonalVPN/Scripts/test_scripts.sh

# 2. 一键构建、Apple Development 签名、打包校验 DMG 并覆盖安装到 /Applications/YG VPN.app
bash outputs/PersonalVPN/Scripts/release-macos.sh --install
```

正式面向其他 Mac 站外分发时，可传入 `--sign-identity "Developer ID Application: ..."` 与 `--notarize-profile "<profile>"` 执行公证与装订。所有构建产物均不包含个人私钥、节点配置或日志。
