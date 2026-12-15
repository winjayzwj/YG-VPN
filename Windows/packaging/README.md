# 意构加速（YG VPN）Windows 离线安装包

在 Apple Silicon macOS 的仓库根目录运行。需要 Python 3.9+、与 `Windows/go.mod` 兼容的 Go、Cargo、curl、patch 和 tar。先备好 Rust 工具链、两种 Windows 目标和 llvm-mingw，再按顺序执行。已在本工作树准备好对应输入的步骤可以跳过。

```sh
python3 Windows/packaging/release.py prepare
export CARGO_HOME="$PWD/Windows/.cache/cargo"
cargo fetch --locked --manifest-path Windows/gpui/Cargo.toml --target x86_64-pc-windows-gnullvm --target aarch64-pc-windows-gnullvm
python3 Windows/gpui/cross/build.py
GOMAXPROCS=2 python3 Windows/packaging/release.py package --version 1.0.23
```

prepare 下载并校验 Mihomo v1.19.34 源码、Wintun 0.14.1 与 NSIS 3.13，准备客户端和核心的 Go 模块缓存。package 用 `netcore.py` 从锁定的源码压缩包离线构建独立进程 `v1.19.34-yg.4`，仅在校验 SHA-256 后的临时目录内应用 `mihomo.patch`，禁止模糊匹配。版本不符时客户端拒绝启动不兼容的核心。`assets/licenses/netcore.py.txt` 与 `assets/licenses/mihomo.patch.txt` 随包提供变更和构建逻辑，复建时去除两个文件的 `.txt` 后缀。对外分发前需核实对应源码与第三方授权材料。下载和工具位于 Windows/.cache/。package 关闭 Go 网络代理，依次构建 amd64 和 arm64。单架构使用 --arch amd64 或 --arch arm64。实际 Go 二进制使用 -X main.version=1.0.23，版本随 --version 替换。命令在临时源码副本中嵌入图标和 asInvoker 清单。

核心补丁还包含 `TestYG` 回归测试。在校验并应用补丁的临时 Mihomo 源码目录内，使用已准备的模块缓存和 `GOPROXY=off go test -tags with_gvisor -run ^TestYG ./dns ./component/nat ./tunnel`，验证映射、并发上限与跨网络缓存隔离。

`cargo fetch` 属于联网准备阶段。`package` 不执行 Rust 编译，从下表的固定目录复制 `yg-desktop.exe`，与 `YG-VPN.exe` 同级安装。只有 Go 启动器接收快捷方式、文件关联和 SCM 启动请求。

| 安装包 | Rust 输入 |
| --- | --- |
| amd64 | `Windows/.cache/target/x86_64-pc-windows-gnullvm/release/yg-desktop.exe` |
| arm64 | `Windows/.cache/target/aarch64-pc-windows-gnullvm/release/yg-desktop.exe` |

脚本拒绝重定向的路径、错误架构、非 GUI 或缺少当前 GPUI 窗口类的 PE。若同目录存在 Cargo 的 `yg-desktop.d`，输出和入口须指向当前工作树。构建方应保留可信的二进制摘要和构建记录，按控制台打印的 SHA-256 核对。路径、类名和自算摘要无法证明签名或源码版本。

打包时脚本用 `Windows/gpui/Cargo.lock`、`Windows/.cache/cargo` 和 `cargo metadata --frozen --filter-platform` 收集依赖。缓存缺失时先补齐准备步骤。安装目录的 `assets/licenses/Rust.txt` 包含目标、UI 和锁文件摘要、依赖版本、来源、许可声明及收集到的正文。发布前核对控制台列出的仅有声明的 crate、交叉编译的渲染器改动及额外素材授权。

两个 Setup EXE 输出到 Windows/dist/。同时构建两种架构时，脚本在 Windows/dist/channel/ 生成两个架构的版本 ZIP、版本化 release.json 和兼容旧客户端的通道 ZIP。--arch 单架构构建只输出该架构的 Setup。--notes 可填写发布说明，--force-update 可设置打包清单的初始 forceUpdate，线上通道采用后台当前活动记录的值。通道清单记录每个 ZIP 内 Setup 的字节数和 SHA-256。

对外品牌名为「意构加速」；为保持旧版本就地升级与卸载兼容，安装路径固定为原生 Program Files 下的 `YG VPN`，主程序名维持 `YG-VPN.exe`（默认本地混合代理端口为 `127.0.0.1:7897`）。`YG-VPN.exe` 的同级 `assets/` 内包含 `mihomo.exe`、`wintun.dll`、`GeoData/`、`ai-policy.json`、`Fonts/`、`YG-VPN.ico` 和许可文件。数据来自显式文件清单。登录身份与设备节点由应用单独配置，包内无预置节点。Mihomo 对应版本的源码归档保存在 `Windows/.cache/downloads/mihomo-source.zip`，可与二进制发布物一并提供。

开始菜单和公共桌面快捷方式（`YG VPN.lnk`）启动普通权限客户端。安装器在 SCM 注册按需启动的 LocalSystem 服务 `YGVPN-TUN`，`ImagePath` 为带双引号的绝对 `YG-VPN.exe` 路径加 `--tun-service`。Explorer 的 `.ygnode` `OpenWithProgids` 指向显式 ProgID（`YG-VPN.Windows.Node`），原默认打开方式由 Windows 保管。

升级和卸载前先断开连接，在托盘菜单点**退出 意构加速**。关闭 GPUI 窗口会保留托盘。安装器接受旧版没有 `yg-desktop.exe` 的原始清单。若新版窗口或托盘仍在运行，安装器会提示退出。遇到陌生安装目录或服务、首次安装时已有同名快捷方式、降级或额外文件，安装器会停止。更新通过同卷目录重命名切换版本，旧目录保留至新服务、注册表和快捷方式配置完成。HKLM 恢复记录使下次运行安装器可回滚中断的事务。卸载入口位于“设置 → 应用 → 已安装的应用”。静默安装支持 `/S`，已注册的 `QuietUninstallString` 支持静默卸载。用户配置与登录资料存放在应用管理的用户目录。

Windows 真机验收应覆盖两种 CPU 上的首次安装、开始菜单启动、`.ygnode` 打开方式、按需 TUN、占用时升级、正常升级和卸载。检查 `sc.exe qc YGVPN-TUN` 返回 `DEMAND_START`、`LocalSystem` 及正确的引号路径。使用普通账户确认安装根目录、主程序、引擎及 DLL 均不可写。事务恢复可在受控虚拟机快照上验证。

应用内更新交接给受保护的安装脚本 `maintenance.ps1`。客户端使用系统目录中的原生 Windows PowerShell 启动下列命令后应断开并退出，释放文件锁。只传入数字版本。助手优先从主域名 `https://vpn.zelya.ai/api/v1/client/release/download/` 重新下载带随机查询参数（`?check=<guid>`）的通道 ZIP 与对应架构版本 ZIP；仅当发生网络或传输异常时，安全清空并重置目标流后自动回退到备用域名 `https://yg-vpn.juvymark1.workers.dev/api/v1/client/release/download/`（明确 HTTP 404/非 200 响应或大小超限时直接报错，不拼接脏数据）。助手核对 `release.json` 中的平台、精确版本和两种架构的资产元数据，在 Program Files 的新目录中接收版本 ZIP，通过文件数、文件名、字节数和 SHA-256 校验后运行对应的 Setup。

```powershell
& "$([Environment]::SystemDirectory)\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "$([Environment]::GetFolderPath('ProgramFiles'))\YG VPN\maintenance.ps1" -UpdateVersion 1.0.12
```


## 发布 Windows 更新

在同一份正式 GitHub Release（如 `windows-v1.0.23`）上传两个 Setup EXE、`Windows/dist/channel/` 中的全部制品、`SHA256SUMS.txt` 和 `accept-windows.ps1`。同一版本的制品使用固定字节，重新构建后请递增版本号。

在管理后台的「版本推送」选择 Windows，指定对应 tag 和强更设置后发布。Worker 从同一 tag 核对两种架构的摘要，将版本 ZIP 和清单写入 R2，然后激活 Windows 版本。客户端及提权安装器通过原有的 `YG-VPN-Windows-Channel.zip` 地址获取当前版本和强更设置。后台撤回或重新激活版本后，下次检查会读取新的设置。

## 离线 Windows 验收

在对应架构的干净 Windows 10/11 虚拟机快照中，从普通权限的原生交互式 Windows PowerShell 5.1 运行。脚本会安装、启动并卸载客户端。先断开测试机网卡，加上 `-RequireOffline` 可确保外部网卡未启用。验收不依赖 Edge。

从构建方可信记录取得对应 EXE 摘要。以下命令在客户机中运行，arm64 替换文件名中的 amd64：

```powershell
$expected = Read-Host 'Paste the trusted SHA-256 of the installer'
.\accept-windows.ps1 -DisposableVM -Installer .\YG-VPN-Windows-amd64-Setup.exe -InstallerSHA256 $expected
```

基础流程核对 PE 架构、安装清单、Rust 摘要与许可、服务、快捷方式和文件关联。脚本按父进程、进程路径和窗口类识别 GPUI，最小化后重复启动应恢复同一窗口。关窗后托盘和当前用户 DPAPI 会话应保留，再次启动应重开窗口。脚本还会通过第二个启动器导入模拟节点，验证真实 Mihomo 经过模拟上游转发本机请求，最后断开并检查主子进程退出和卸载清理。

每轮使用新快照，按验收目标追加参数。

- `-PreviousInstaller .\old\YG-VPN-Windows-amd64-Setup.exe -PreviousInstallerSHA256 $oldExpected` 先装受信的同架构旧包，再原位升级。用旧包单独的可信摘要赋值给 `$oldExpected`。旧包须无 GPUI 且版本更低。
- `-ProxyRecovery` 在测试机新用户下最小化 GPUI，先以本地模式连接，再显式启用系统代理，强制结束本次启动的主进程，检查 WinINet 恢复和子进程退出，再验证重启。如果仍有进程占用，脚本会报错并保留现场，需还原快照。
- `-TunService` 通过应用的 UAC 接口启动按需服务，验证服务预检并等待服务随客户端退出。此选项不创建网络隧道。

实际 TUN 驱动、可见托盘图标、在线更新和发布签名需另行验收。脚本保留应用自己的用户缓存以便复查，完成后还原快照。
