# Clash Party 在这台 Mac 上如何分流

## 安装包与源码

已核对 `/Applications/Clash Party.app` 的版本为 2.0.5，包标识为 `party.mihomo.app`。应用内的 Electron Framework 是 43.8.11。`app.asar` 的入口是 `out/main/index.js`，preload 使用 `out/preload/index.cjs`。REA 在所选文件中识别到 BrowserWindow、context bridge 和 IPC。对应版本的源码使用 React 和 TypeScript 编写界面，preload 用 IPC 把操作交给主进程。 [上游 v2.0.5](https://github.com/mihomo-party-org/clash-party/tree/v2.0.5) · [preload](https://github.com/mihomo-party-org/clash-party/blob/v2.0.5/src/preload/index.ts)

主进程把配置、订阅与覆写合成为运行配置，并通过 Mihomo 控制接口管理核心。本机运行的 `Contents/Resources/sidecar/mihomo` 自报版本为 v1.19.34。REA 从该 Mach-O 读取到 Go 1.26.11 和主模块 `github.com/metacubex/mihomo`。连接的进程识别、域名匹配、IP 网段匹配和出口选择位于代理核心。 [配置生成源码](https://github.com/mihomo-party-org/clash-party/blob/v2.0.5/src/main/core/factory.ts) · [核心接口](https://github.com/mihomo-party-org/clash-party/blob/v2.0.5/src/main/core/mihomoApi.ts) · [Mihomo 规则](https://wiki.metacubex.one/config/rules/)

## 本机规则快照

读取来源为 Clash Party 生成的 `work/config.yaml`，与本机运行核心的规则及策略组选择核对。此次有 7,695 条，使用 9 类匹配，无外部 rule-provider。按当时的策略组选择折算，4,976 条直连，2,719 条使用远程出口。这里的数值是规则条数，不能据以估算流量比例。

YG VPN 保留 SwiftUI 界面和独立的 WireGuard 节点。选择「本机 Clash」后，复用本机已安装的 Mihomo 核心运行独立配置；普通远程出口指向 YG 当前节点，直连和拒绝保留对应行为。仅已发给 YG 的请求参加分流。订阅凭据和原代理节点不进入 YG 安装包。

## 实现与实测记录

1. 在旧版的独立实例上申请混合端口，观察到设置回执成功、监听地址却没有切换。升级后，用同一个空闲端口完成 HTTP、HTTP CONNECT 和 SOCKS5 测试，占用端口被拒绝，原端口继续工作。
2. 直接用第二个 Mihomo 进程接收测试连接时，放在 `ChatGPT.app/Contents/MacOS` 下的测试客户端错误命中直连。YG 将回环连接两端对应到发起进程，并将进程匹配结果传给隔离的 Mihomo。原有独立进程规则在原位置参加匹配，AI 优先规则位于它们之前。
3. 在同一目标地址上，普通测试进程走直连，放在 ChatGPT、Antigravity、Gemini 应用路径下的测试进程分别走 YG。安装包实测中，这三种路径分别通过 YG 的 HTTP 或 SOCKS5 入口请求外部 IP 服务，结果均为 `172.237.6.124`。这些测试使用受控客户端，未操作任何 AI 账号。
4. 在 Swift 宿主中复测持续打开的就绪管道、切换规则来源、热改端口和占用回滚。合并界面与网络代码后进行 Release 构建、开发签名和 DMG 挂载验证，并核对本机 Clash 配置文件摘要和系统代理。

在其他 Mac 上使用「本机 Clash」需要有兼容的 Clash Party 和可读取的规则源。目前验收的数据集没有外部 rule-provider。进程身份取不到时仍会匹配专用服务域名，其他目的地交给后续规则。 [适配器与支持范围](PersonalVPN/Policy/README.md)

## 证据范围

- REA 的 ASAR 证据为 `ev_5d1b5c8d4eb783631d727f7f9ece325e1e2b64bd2df8dff5ca20229f70af8413`。本次选择了 manifest、main 和 preload。附带的解包原生工具 `file-icon` 与 ASAR 内记录的散列不同。该差异已记录，未据此判断原因。安装包通过 macOS `codesign --verify --deep --strict`。
- 内核证据为 `ev_ca53d1e6b121528c0db140e634693e120e4f8b0bfccaa32a4cb85f3bf174c103`。其中是静态构建元数据，规则计数来自本机运行配置和控制接口。
