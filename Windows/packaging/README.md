# 意构加速（YG VPN）Windows 离线安装包

在 Apple Silicon macOS 的仓库根目录运行。需要 Python 3.9+、与 Windows/go.mod 兼容的本机 Go、curl 和 tar。

```sh
python3 Windows/packaging/release.py prepare
GOMAXPROCS=2 python3 Windows/packaging/release.py package --version 1.0.13
```

prepare 下载并校验 Mihomo v1.19.34、Wintun 0.14.1、Mihomo 源码及 NSIS 3.13，准备当前 Go 模块缓存。下载和工具位于 Windows/.cache/。package 关闭 Go 网络代理，依次构建 amd64 和 arm64。单架构使用 --arch amd64 或 --arch arm64。实际 Go 二进制使用 -X main.version=1.0.13，版本随 --version 替换。命令在临时源码副本中嵌入图标和 asInvoker 清单。

两个 Setup EXE 输出到 Windows/dist/。同时构建两种架构时，脚本在 Windows/dist/channel/ 生成两个架构的版本 ZIP、版本化 release.json 和兼容旧客户端的通道 ZIP。--arch 单架构构建只输出该架构的 Setup。--notes 可填写发布说明，--force-update 可设置打包清单的初始 forceUpdate，线上通道采用后台当前活动记录的值。通道清单记录每个 ZIP 内 Setup 的字节数和 SHA-256。

对外品牌名为「意构加速」；为保持旧版本就地升级与卸载兼容，安装路径固定为原生 Program Files 下的 `YG VPN`，主程序名维持 `YG-VPN.exe`（默认本地混合代理端口为 `127.0.0.1:7897`）。`YG-VPN.exe` 的同级 `assets/` 内包含 `mihomo.exe`、`wintun.dll`、`GeoData/`、`ai-policy.json`、`Fonts/`、`AvatarsRuntime/`、`Brand/`、`YG-VPN.ico` 和许可文件。数据来自显式文件清单。登录身份与设备节点由应用单独配置，包内无预置节点。Mihomo 对应版本的源码归档保存在 `Windows/.cache/downloads/mihomo-source.zip`，可与二进制发布物一并提供。

开始菜单和公共桌面快捷方式（`YG VPN.lnk`）启动普通权限客户端。安装器在 SCM 注册按需启动的 LocalSystem 服务 `YGVPN-TUN`，`ImagePath` 为带双引号的绝对 `YG-VPN.exe` 路径加 `--tun-service`。Explorer 的 `.ygnode` `OpenWithProgids` 指向显式 ProgID（`YG-VPN.Windows.Node`），原默认打开方式由 Windows 保管。

升级和卸载前请断开连接并退出客户端。程序被占用、发现陌生安装目录或服务、已有同名快捷方式（首次安装）、降级或发现额外文件时，程序会停止。更新通过同卷目录重命名切换版本，旧目录保留至新服务、注册表和快捷方式配置完成。HKLM 驱动的恢复记录使下次运行安装器可回滚中断的事务。卸载入口位于“设置 → 应用 → 已安装的应用”。静默安装支持 `/S`，已注册的 `QuietUninstallString` 支持静默卸载。用户配置与登录资料存放在应用管理的用户目录。

Windows 真机验收应覆盖两种 CPU 上的首次安装、开始菜单启动、`.ygnode` 打开方式、按需 TUN、占用时升级、正常升级和卸载。检查 `sc.exe qc YGVPN-TUN` 返回 `DEMAND_START`、`LocalSystem` 及正确的引号路径。使用普通账户确认安装根目录、主程序、引擎及 DLL 均不可写。事务恢复可在受控虚拟机快照上验证。

应用内更新交接给受保护的安装脚本 `maintenance.ps1`。客户端使用系统目录中的原生 Windows PowerShell 启动下列命令后应断开并退出，释放文件锁。只传入数字版本。助手优先从主域名 `https://vpn.zelya.ai/api/v1/client/release/download/` 重新下载带随机查询参数（`?check=<guid>`）的通道 ZIP 与对应架构版本 ZIP；仅当发生网络或传输异常时，安全清空并重置目标流后自动回退到备用域名 `https://yg-vpn.juvymark1.workers.dev/api/v1/client/release/download/`（明确 HTTP 404/非 200 响应或大小超限时直接报错，不拼接脏数据）。助手核对 `release.json` 中的平台、精确版本和两种架构的资产元数据，在 Program Files 的新目录中接收版本 ZIP，通过文件数、文件名、字节数和 SHA-256 校验后运行对应的 Setup。

```powershell
& "$([Environment]::SystemDirectory)\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "$([Environment]::GetFolderPath('ProgramFiles'))\YG VPN\maintenance.ps1" -UpdateVersion 1.0.12
```


## 发布 Windows 更新

在同一份正式 GitHub Release（如 `windows-v1.0.13`）上传两个 Setup EXE、`Windows/dist/channel/` 中的全部制品、`SHA256SUMS.txt` 和 `accept-windows.ps1`。同一版本的制品使用固定字节，重新构建后请递增版本号。

在管理后台的「版本推送」选择 Windows，指定对应 tag 和强更设置后发布。Worker 从同一 tag 核对两种架构的摘要，将版本 ZIP 和清单写入 R2，然后激活 Windows 版本。客户端及提权安装器通过原有的 `YG-VPN-Windows-Channel.zip` 地址获取当前版本和强更设置。后台撤回或重新激活版本后，下次检查会读取新的设置。

## 离线 Windows 验收

在对应架构的干净 Windows 10/11 测试环境中，从普通权限的交互式 Windows PowerShell 5.1 运行。脚本会安装并卸载意构加速（YG VPN），启动桌面窗口，核对桌面壳层 HTML 标题（`<title>意构加速`），并检查服务、快捷方式与代理恢复。它会先检查现有安装与用户配置。独立窗口验收使用系统安装的 Edge。需要完全离线验收时，断开测试机网卡并加上 `-RequireOffline`。

从构建方可信记录取得对应 EXE 摘要。以下命令在客户机中运行，arm64 替换文件名中的 amd64：

```powershell
$expected = Read-Host 'Paste the trusted SHA-256 of the installer'
.\accept-windows.ps1 -DisposableVM -Installer .\YG-VPN-Windows-amd64-Setup.exe -InstallerSHA256 $expected
```

可追加 `-ProxyRecovery` 让脚本在此全新用户下打开系统代理，中断本次启动的客户端，重启后检查 WinINet 恢复和所有权记录清除。可追加 `-TunService` 通过应用自身的 UAC 接口启动按需服务，验证服务预检并等待服务随客户端退出。此选项不创建网络隧道。基础流程检查服务为按需且已停止，验证独立 Edge 窗口、当前用户 DPAPI 会话、第二次运行启动器导入模拟节点，并令唯一响应从本地 HTTP 源经过模拟上游代理和真实 Mihomo 返回。随后断开、退出、卸载并检查服务和快捷方式。实际 TUN 驱动、在线更新与发布签名需分别在对应环境验收。脚本只打印阶段结论，保留应用自己的用户缓存以便复查，完成后还原快照。
