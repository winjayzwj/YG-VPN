# 意构加速（YG VPN）for Windows

Windows 10/11 客户端，对外品牌名为「意构加速」（为保证旧版本就地升级与卸载兼容，安装包文件名、安装目录 `Program Files\YG VPN`、主程序 `YG-VPN.exe`、服务名 `YGVPN-TUN` 与注册表标识沿用 `YG VPN` / `YG-VPN`）。Intel 和 AMD 电脑使用 `dist/YG-VPN-Windows-amd64-Setup.exe`，Windows on Arm 使用 `dist/YG-VPN-Windows-arm64-Setup.exe`。安装后从开始菜单打开应用。桌面窗口和托盘以普通用户身份运行，安装与 TUN 服务启动会触发 Windows 授权。

## 首次连接

1. 点击左下角「登录账号」，登录并同步分配给本设备的线路（默认控制面优先连接 `https://vpn.zelya.ai`，网络异常时自动回退至 `https://yg-vpn.juvymark1.workers.dev`），或在「节点库」导入本设备的 WireGuard `.conf`、YG `.ygnode` 或 Clash YAML。Windows 单独生成设备标识和 WireGuard 密钥。安装包不携带仓库中带私钥的预置配置。
2. 在「概览」选择线路后连接。默认提供回环混合代理 `127.0.0.1:7897`。应用可以单独配置这个地址，也可在「概览」打开「系统代理」为采用 Windows 系统代理的应用配置同一端口。
3. 需要系统级网络接管时，在「概览」授权并启用 TUN。延迟、出口 IP、收发字节在「概览」查看，代理组在「分流规则」中选择。「断开」会释放意构加速建立的连接并按所有权记录恢复 Windows 代理设置。

SSH 中继需要与节点匹配的设备私钥与主机公钥，并需要 Windows OpenSSH 客户端。远程订阅的可用性取决于其上游，账号同步、节点实际可达性及流量上报需要目标机器验证。

## 功能与源码

| 使用场景 | Windows 实现 |
| --- | --- |
| 节点、订阅与规则 | 单节点与整份订阅导入、批量提取本地节点、远程刷新、改名、导出、导入独立规则快照、内置 GeoData、AI 规则与自定义规则。见 `profiles/`、`library.go`、`preview.go`。 |
| 连接、分流与诊断 | 独立 Mihomo 核心、WireGuard、SSH 中继、UDP 端口固定、局部与全局代理、TUN、代理组选择和测速、运行规则和 provider、流量统计、脱敏诊断。见 `engine/`。 |
| 账号与设备 | 登录、令牌刷新、主控双域名回退（优先 `https://vpn.zelya.ai`，备用 `https://yg-vpn.juvymark1.workers.dev`）、同步线路、资料、头像、改密、设备吊销、退出及按设备和节点上报流量。会话与节点库使用 Windows DPAPI 保护。见 `account/`。 |
| Windows 桌面 | 托盘连接与退出、单实例唤起、文件打开方式、开机启动、记忆上次连接、意外退出后的代理恢复、连接恢复、以及「设置」中的跟随系统、浅色与深色主题。见 `gpui/`、`native.go`、`platform/`、`desktop.go`。 |
| 发布与更新 | 独立的 amd64 和 arm64 安装器、受保护的安装目录、卸载与升级。Windows 更新使用单独的清单与包名，优先从 `https://vpn.zelya.ai` 下载并在传输异常时回退至 `https://yg-vpn.juvymark1.workers.dev`。见 `packaging/`。 |

主窗口 `yg-desktop.exe` 由托盘进程 `YG-VPN.exe` 启动，默认大小为 860 × 540。GPUI Kit 窗口通过继承的匿名管道访问 Go 后端，无需读写会话凭据。关闭窗口后托盘保留。点击托盘可重新打开窗口，通过托盘菜单「退出」结束整个应用。

「订阅管理」「分流规则」「网络诊断」「我的账号」保留高级面板入口。批量导入、导出、更改资料、设备吊销、规则编辑等功能仍使用原有本地网页。它使用本机随机端口与每次启动独立的会话令牌。TUN 通过以服务方式运行的同一主程序启动。特权端只接收受到约束的转发参数，节点凭据由普通用户侧的核心处理。

Windows 登录时上报 `clientType: windows` 和系统版本，控制面按 Windows 记录登录审计。旧版 Windows 会话会在下次刷新令牌时自动识别为 Windows。设备密钥、用户登录会话和流量按设备区分。

## 接管与恢复

- 普通连接、切线、唤醒和自动恢复都会让出其他程序管理的系统代理。断开时开启「系统代理」只保存偏好。要明确替换原代理，请先连接，再在「概览」打开「系统代理」。看到「代理已让出」时，单独使用本地端口不受影响。运行中观察到其他程序接手或用户停用后，会在 YG 自己的注册表项记录暂停自动接管的标记，重启后仍然有效。再次明确启用并成功接管后清除标记。系统代理写入前检查注册表通知、监听者和当前设置。恢复记录中的 PAC 与绕过列表只保存摘要。WinINet 最后检查与写入之间仍有竞争窗口，要求完全不写系统代理时请只用本地端口。关闭 TUN 恢复进入前的模式，无法确认历史偏好时只开启本地端口。旧配置中两个开关同时开启时，优先保留 TUN。
- 如果原代理已配置却暂时不监听、双栈地址的所有者冲突，或启动期间原程序发生变化，本次只开独立本地端口，保留系统配置。原代理恢复后，如需接管可再次手动开启。若本地端口与 Windows 手动代理地址冲突，即使它暂时空闲也会阻止绑定，请在高级设置中选择其他端口。
- 守护进程确认就绪后才写入 WinINet。回执记录原代理标志、地址和可核实的本地监听进程身份。恢复前复核所有权，写后再读取。检测到其他程序接管就停止争用。原监听已失效或身份改变时，跳过该回环端点。强制终止依赖独立守护进程，整机断电依赖下次启动时复核回执。
- 浏览器可能把 `127.1`、`0177.01` 和 `0x7F.0x1` 识别为同一个本地地址。端口检查会识别这些别名。恢复时保留原来的拼写，原进程无法核实时不会向陌生监听者恢复流量。应用不会解析普通域名来推断本机地址。
- Windows 绕过列表同时覆盖常用 HTTP 和 HTTPS 流量时，应用保留原配置并使用本地端口。只绕过其中一个协议时，另一种协议仍可使用代理，状态显示“路径待确认”。运行中移除大范围绕过规则后会重新验证出口。普通站点例外仍由各应用和 Windows 解释，程序不会清空绕过列表。
- 只有核心运行、当前线路在最近 60 秒通过 HTTPS 出口检查、系统代理或 TUN 仍接管，且模式不是直连时，才显示「已连接」。本地端口、直连、代理让出、网络不可用分别显示。「已连接」不能证明所有应用都采用该线路，诊断单独说明 DNS 验证范围。
- 「策略直连」表示当前策略组指向 DIRECT。「路径待确认」表示负载均衡等策略无法确定唯一出口或正在切线。两者都不会当作节点失效反复重启。系统通知丢失时，每 30 秒重新核对默认路由、网关和地址变化。
- 挂起和无可用默认路由期间暂停探测、自动恢复和切线回退倒计时。恢复后复验。持续失联至少 45 秒且连续三轮都无法验证延迟和出口时，已验证过的会话可以尝试自愈。自动启动按 5 到 60 秒退避，同一监控进程在任意连续 5 分钟内最多 3 次自动修复。关闭自动重连或手动断开可停止重试。需要 TUN 重新提权时等待用户操作。

## TUN 模式的 DNS 和路由

- 用户核心的公共解析使用已有的两个 HTTPS DNS 上游。一般查询跟随主策略组，直连和节点域名的引导查询使用直连 HTTPS DNS，不自动降级至明文。局域网的 `lan`、`local`、`home.arpa` 和 `internal` 保留系统解析。企业自定义内网域名、门户网络及限制 HTTPS DNS 的网络可能受影响。仅本地代理模式继续使用原解析策略。
- 服务核心转发 DNS，不重复缓存或把已解析的 IP 改写为域名。切网时由用户核心同步清除答案缓存、隔离上一网络的在途查询，保留 Fake-IP 映射。原 TUN 出口网卡消失、有替代 IPv4 默认路由且持续至少 3 秒时，按自动重连开关和原有重试限额重新绑定。手动断开优先。
- TUN 就绪后每 5 秒复核接口身份、IPv4 和适用的 IPv6 样本及本地 TCP/UDP 监听归属。退出时复核本次接口的转发路由。仍有残留或无法确认时报告错误，不按名称、前缀或接口编号批量删除路由。
- Windows 安装包使用独立的 Mihomo v1.19.34-yg.4。UDP 会话按来源、实际监听地址与端口、原始目标和 DNS 映射区分，避免同一套接字访问新目标时沿用旧直连。直连 UDP 根据解析后的实际目标选择 IPv4 或 IPv6 套接字。命中代理但代理不支持 UDP 时由核心立即拒绝，显式 PASS 仍会继续匹配。没有可用成员的代理组会拒绝转发。明确配置的 DIRECT 仍有效。入站 UDP 队列在各个工作协程间分配约 1,024 个包的突发容量，每个协程保留至少 64 个位置。每个核心最多保留 8,192 条 UDP 映射，含正在拨号的连接。满额时保留已有会话，丢弃新会话的数据包，待连接关闭或空闲超时后再接纳。只支持 UDP 的应用可能中断，支持 TCP 的应用可自行回退。没有自动替换浏览器的 DoH 策略。
- 切网清理 DNS 时更新 UDP 会话代次，关闭旧代次的会话。策略组选线变化会清理经过该组的 UDP 会话。同一套接字到同一目标可按可见的 QUIC 连接 ID 绑定不同线路，最多同时追踪 64 个连接。出现多个候选且无法唯一确认时丢弃歧义数据包。出口与延迟探测绑定当前线路和前置代理的实例。流量通道同时报告选线变化，断流或超过 3 秒未收到有效观测时暂停显示已连接。用户配置的普通直连不受影响。切换线路或休眠不会清空后台自动恢复的五分钟预算。
- TUN 启动与运行时还会绑定自己的地址，通过 UDP、TCP 分别向隧道网关查询保留测试名称 `yg-tun-health.invalid`，应答来自服务核心内置的地址映射。它能发现部分读包停转，不能证明公网可用。只有确认进程、路由、DNS 和临时目录已清理后，才允许同一授权客户端复用服务窗口重试。
- 掉电恢复发现系统代理已被用户关闭后，会把让出状态传给新会话。自动连接和普通重连不会自行打开它。切换其他 VPN 时，系统会区分同一网卡上的整网默认路由和成对半网路由。
- 未设置全局 DNS 阻断。浏览器自带 DoH、系统多网卡解析、直连规则以及未进入隧道的流量，仍需在隔离 Windows 环境用实际流量验收。

## 配置兼容范围

- 内置 WireGuard 单节点接受一个 Peer。含多个 Peer 的 wg-quick 文件会提示格式限制。
- TUN 可以按进程、源地址和源端口分流。每份配置上限为 64 个入站条件和 64 种非空匹配组合。依赖原始源地址的 GeoIP、ASN 或 RULE-SET 修饰符，以及动态 classical 规则源中的源地址、端口或进程条件，超出本版 TUN 的处理范围。首次连接会指出不兼容的条件，已有动态规则刷新失败时继续使用上次通过校验的规则。
- Windows 安装器为本地未签名构建。两个架构的安装包、验收脚本 `accept-windows.ps1` 和 `SHA256SUMS.txt` 均输出到 `Windows/dist/`。Windows 端的 UAC、Wintun、DPAPI、安装、升级与卸载需要在对应架构的 Windows 环境中验收。

## 本地构建和验证

在仓库根目录执行。发布脚本从仓库只读复制使用许可、品牌与 GeoData 资源，下载的工具、模块缓存与成品均留在 `Windows/` 内。

```sh
# 在 Apple Silicon macOS 上准备 Rust 的两种 gnullvm 目标与 llvm-mingw，见 packaging/README.md。
export CARGO_HOME="$PWD/Windows/.cache/cargo"
python3 Windows/packaging/release.py prepare
cargo fetch --locked --manifest-path Windows/gpui/Cargo.toml --target x86_64-pc-windows-gnullvm --target aarch64-pc-windows-gnullvm
python3 Windows/gpui/cross/build.py
GOMAXPROCS=2 python3 Windows/packaging/release.py package --version 1.0.23

(cd Windows && GOWORK=off GOMAXPROCS=2 go test -p 1 ./...)
node --test Windows/ui/tests/*.mjs Windows/engine/*.test.mjs Windows/account/*.test.mjs
```

原生窗口单元测试与离屏点击测试可在带 Metal 的 Mac 上串行运行。预览使用内存样例，跨进程用例还会通过管道导入本地测试配置，使用内存库。

```sh
export CARGO_TARGET_DIR="$PWD/Windows/.cache/target" CARGO_BUILD_JOBS=2
(cd Windows/gpui && cargo test --locked && cargo run --locked --features preview -- --render-test)
(cd Windows && GOWORK=off YG_VERIFY_UI="$CARGO_TARGET_DIR/debug/yg-desktop" go test -p 1 -count=1 -run '^TestNative' .)
```

本机已获取项目指定的 macOS Mihomo 时，可额外检查实际代理转发。测试用独立临时目录、随机回环端口和本地 HTTP 服务。

```sh
(cd Windows && YG_VERIFY_CORE="$PWD/../Vendor/Mihomo/yg-mihomo" GOWORK=off GOMAXPROCS=2 go test -p 1 -run '^TestCoreLoopback$' -v .)
```

向 GitHub Release 上传双架构制品后，从管理后台的 Windows 页签发布。安装器编译成功与 Windows 系统验收分别记录；首次发布前，在干净的 Windows 测试机运行 `packaging/accept-windows.ps1`，验证对应架构的安装、连接、代理恢复及卸载。打包依赖、升级、R2 发布顺序与系统验收命令见 [打包说明](packaging/README.md)。
