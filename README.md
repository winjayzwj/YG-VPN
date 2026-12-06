# YG VPN

原生 macOS 菜单栏客户端（SwiftUI + AppKit + 内置 `yg-mihomo`）与 Cloudflare Workers 控制面。

## 目录结构

```text
.
├── App/                     # SwiftUI / AppKit 客户端源码与引擎控制
├── Shared/                  # App 与 NetworkExtension 共享模型（.ygnode / WireGuard 解析）
├── Tunnel/                  # NetworkExtension 系统扩展目标
├── PersonalVPN.xcodeproj/   # Xcode 工程（scheme: PersonalVPN，产物: YG VPN.app）
├── ProxyEngine/             # Go 辅助程序 yg-tunnel（relay-bridge / helper-daemon）与 build-macos.sh
├── Policy/                  # 离线 Clash 规则快照与 YAML 导入辅助脚本
├── Assets/                  # 菜单图标、离线 GeoData、预置默认节点（DefaultNodes/）与开源许可声明
├── Vendor/                  # WireGuardKit 本地包与 yg-mihomo 存放目录
├── Relay/                   # WireGuard SSH 中继文档与服务端脚本
├── Scripts/                 # 依赖拉取、发布打包、离线测试与节点签发脚本
└── worker/                  # Cloudflare Workers 控制面（Hono + Neon PostgreSQL + Web 管理后台）
```

## 快速开始

### 1. 获取本地核心依赖

`Vendor/Mihomo/yg-mihomo` 不随 Git 提交，新环境先拉取：

```sh
bash Scripts/fetch-deps.sh
```

### 2. 运行离线验证

```sh
# ProxyEngine Go 单元测试
cd ProxyEngine && GOWORK=off go test -mod=readonly ./...

# 发布与运维脚本离线测试
bash Scripts/test_scripts.sh
```

### 3. 构建、签名与安装 macOS 客户端

产物统一输出至 `dist/YG VPN.app` 与 `dist/YG-VPN-macOS-arm64.dmg`（不含私钥、个人配置或日志）：

```sh
# 仅构建、签名并校验 DMG
bash Scripts/release-macos.sh

# 构建打包后覆盖安装至 /Applications/YG VPN.app（绝不触碰 Clash Party）
bash Scripts/release-macos.sh --install
```

对外分发公证可附加 `--sign-identity "Developer ID Application: ..."` 与 `--notarize-profile "<profile>"`。

### 4. Cloudflare Workers 控制面部署

详见 [worker/README.md](worker/README.md)：

```sh
cd worker
npm ci
npx tsc --noEmit
npm test
npx wrangler deploy
```

## 相关文档

- [ProxyEngine/README.md](ProxyEngine/README.md)：`yg-tunnel` 辅助进程与受限 root 守护服务
- [Policy/README.md](Policy/README.md)：离线 Clash 规则快照适配器
- [Relay/README.md](Relay/README.md)：WireGuard SSH 中继方案
- [Assets/ThirdPartyNotices.txt](Assets/ThirdPartyNotices.txt)：第三方开源许可声明
