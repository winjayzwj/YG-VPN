# Mac 客户端离线验收

测试使用合成节点、临时目录、回环 TCP 和本机 Unix 套接字。库单元测试在编译时用 `tests/support/offline.rs` 替换账号服务和系统入口。`tests/mock_curl.py` 与 `tests/support/native.py` 模拟订阅、出口和系统命令，只生成固定响应，不执行输入的授权脚本。钥匙串使用内存替身，设备标识测试使用独立的临时偏好域。进程控制、私有文件、加密、认证转发和监听释放另外用真实本机组件验证。真实核心只做配置校验或在本机回环转发，不创建 TUN。

## 怎样复验

先按 [Mac 构建说明](../README.md) 准备工具链和依赖，在仓库根目录串行执行。不要同时运行多个占用大量内存的构建。

```sh
export CARGO_BUILD_JOBS=2 CARGO_NET_OFFLINE=true GOTOOLCHAIN=local GOPROXY=off
(cd Mac && cargo fmt --check && cargo clippy --locked --all-features --all-targets -- -D warnings)
(cd Mac && cargo test --locked --all-features --all-targets -- --test-threads=1)
(cd ProxyEngine && GOWORK=off GOMAXPROCS=2 go test -race -mod=readonly -p 1 -count=1 -run '^Test(Guarded|PropertyGuarded|PropertyReadyExitOrder|HelperDaemon)' ./...)
```

打包完成后，运行 `bash Mac/verify-package.sh`。它会将签名包内的守护程序和核心复制到独立测试目录，比对字节并重跑网络测试。再用 `tests/signed_helper.py` 调用包内 `yg-tunnel relay-bridge`，经 IPv4 回环进行 48 次 UDP 往返和 3 次重拨请求，核对源端口保持及退出后的两个端口能否重新绑定。强制停止仅针对测试自己启动的子进程。需要确认正确认证可以双向传输，错误认证和阻断后的请求均不转发，已有连接两端关闭，端口能重用，持有者退出后监听消失。

## 流量上报复验

在仓库根目录运行 `(cd Mac && cargo test --locked --offline --all-features --lib traffic -- --test-threads=1)`。测试控制面按接收月份、账号和节点记录收发字节。真实核心用例通过本机回环传输下行 8,192 字节、上行 4,096 字节，退出后检查客户端累计、模拟控制面和账号页总量均为 12,288 字节。其余用例覆盖换节点、换账号、计数重置、网络恢复、跨月补报以及回执丢失时不重复记账。

## Go 完整回环复验

下面的 Go 全覆盖检查和表中涉及 `TestGuarded*`、`helper_session_test.go` 等的检查适用于包含配套增强版后台服务及其测试的工作树。当前预览包沿用已提交的协议 3 服务，包内程序的回环验收使用 `bash Mac/verify-package.sh`。

在 Apple Silicon Mac 的仓库根目录运行 `bash Mac/quality/go_coverage.sh`。可传一个整数打乱执行顺序，例如 `bash Mac/quality/go_coverage.sh 208192`。脚本在 `Build/go-coverage.*` 下生成一组独立结果。默认不下载工具或依赖。

- 启用 CGO 和竞态检测，执行 `ProxyEngine` 的全部测试。用 `go list` 核对编译进本次目标的 Go 文件与 CGO 文件。直接读取每个区间的语句数和执行次数。有未覆盖语句、文件缺失、跳过的测试、测试期间源码变化或竞态报告都会失败。
- `full.cover` 保存 Go 原始计数，`functions.txt` 为函数覆盖率，`full.test` 为测试输出，`sources.sha256` 为本轮校验清单。分母只包含当前平台上 Go 工具链能插桩的产品语句。C 实现、其他平台的替代文件、第三方核心和 Rust 不在这个分母中。
- UDP 测试的端口申请、通信、回收都使用 IPv4 或 IPv6 回环。SSH 使用临时脚本。后台核心使用子进程替身，套接字和恢复文件位于临时目录。用户态的测试进程不会创建 TUN、安装服务、刷新 DNS 或更改系统偏好。原生偏好读取可只读运行，所有非空更新只在内存中编码或交给测试替身。

## Rust 行覆盖率

在 Apple Silicon Mac 上，使用与当前 Rust 匹配的 `llvm-tools-preview` 和 Python 3.9 或更高版本。从仓库根目录运行以下命令。输出目录须为新目录，避免混入上次的计数。

```sh
python3 Mac/quality/measure.py "Build/mac-coverage-$(date +%Y%m%d-%H%M%S)" --window --require-complete
```

该脚本只给本项目插桩。依次执行全部 Rust 测试、守护进程回环测试、进程退出测试、渲染测试和可选的原生窗口操作。使用 `--window` 时会打开独立标识和空主目录的 YG Coverage。它只读取代理状态和服务是否就绪。按 ⌘⇧M 打开面板，点「打开」回主窗口，按 ⌘W 隐藏，再唤起后按 ⌘Q 退出。无需连接、授权、登录或保存。无图形会话时可省略两个参数，仅统计自动测试，原生启动路径会显示缺口。

`coverage.py` 汇总各目标的 LLVM LCOV 行记录，按规范路径和行号去重。不计 `preview.rs`、`desktop_tests.rs` 及各模块末尾的单元测试代码。所有产品模块都应有计数。检查 `coverage.json` 和 `uncovered.csv`，`--require-complete` 在有任何未命中的产品行时返回失败。统计针对本次编译中 LLVM 可记录的 Rust 产品行，分支、Go 语句、外部核心、系统服务及实际公网行为应分别验收。

## 回归与不变量

| 出错场景 | 期望性质 | 对应检查 |
| --- | --- | --- |
| 同端点多账号、重导与满库替换 | 凭据、来源和固定 IP 均参与身份比较。新增保序、重复幂等，容量按最终集合计算，失败保留旧快照 | `tests/properties.rs` 的 `batch_is_ordered`、`sync_capacity`，证明组 `import` |
| 同名同址、换服和撤销订阅 | 仅双向唯一的匹配可继承收藏与固定出口。被移除的固定节点不能自动换到其他地址 | `refresh_preserves`、`indistinguishable_duplicates`、`tests/sources.rs`，证明组 `refresh` |
| 登录超时、代理不可用或响应丢失 | 使用旧版主地址与直连优先顺序，失败后按需切换系统代理和备用域名。已上传凭据的请求不自动重发。非接口返回的 401/403 不清空会话 | `tests/support/account.rs`、`tests/support/offline.rs` |
| 系统网络栈、回车提交、首轮同步失败 | URLSession 实际请求只发往回环，验证 JSON、禁止跳转、上传后断线与响应限长。回车不重复提交，登录成功先保存再同步 | `tests/support/url_session.rs`、`login_is_persisted`、`quit_after_login` |
| 旧版和新版设备标识 | 保留已有 UUID，保存新设备标识后再提交。旧版登录会话不参与迁移 | `existing_and_mac_style_identity`、`device::tests`、`retry_after_an_uncertain_login` |
| 重复来源、错误订阅与账号到期 | 重复来源拒绝整批，载荷无效保留上次可用配置，撤销授权移除账号来源，临时失败保留本地数据。凭据刷新最多一次 | `same_source_twice`、`invalid_subscriptions`、`sync_reports`、`src/sources.rs` 的模拟响应矩阵 |
| 密码含分隔符、IPv6 带端口、导入扩展字段 | 认证拆分不丢失，错误不输出敏感值，代理不能注入监听器或文件选项 | `credentials_survive`、`bracketed_ipv6`、`imports_cannot_replace`、`tests/contracts.rs` |
| 编辑后丢失 TLS，编辑订阅改写连接 | 改名保留 TLS，显式切换协议遵循目标协议，订阅节点只编辑固定出口，非法改动原子失败 | `editing_an_imported_tls_proxy`、`edit_respects_subscription`、`invalid_edits` |
| 旧搜索结果和旧延迟残留 | 缓存序列始终等于重新扫描。改名、收藏不丢测量，改认证、地址、来源或固定出口清除旧测量 | `cached_search`、`last_good_metrics`、`quick_switch`、`command_sequences` |
| 旧事件复活已阻断连接，代号回绕 | 只允许当代有效事件，取消、阻断后只能停止。代号耗尽时不复用 | `active_generation`、`src/state.rs`、`tests/connection.rs`，证明组 `link` |
| 正在建隧道时取消、启动回复丢失 | 请求前后检查取消，只释放归属能确认的会话。预检失败不启动，配置读完即清理 | `tun_start_never`、`preflight_rejects`、`cancellation_during_readiness` |
| 路由或选择器变化 | 固定会话先拒绝、清理连接并核实当前策略。无法确认时报告风险，不依据单一选择器值宣称阻断 | `pinned_route_drift`、`a_reject_selector_alone`、`a_stale_success` |
| 首次重连超时 | 只有在线后丢失核心才进入重连。首次重试遇到临时错误仍有一次机会，取消和非瞬时错误终止 | `retry_budget_survives`、`only_a_double_timeout`、`local_socket_timeouts` |
| 统计接口失联 | 两次读数失败不能单独证明进程退出。暂停显示旧速率和通过状态，恢复时保留别的错误 | `a_live_tunnel_is_not`、`missed_traffic_invalidates` |
| 核心就绪与退出同时发生 | 已退出的核心不得重新登记。并发空闲启动只能有一个成功，陈旧停止不影响下一代 | `TestPropertyReadyExitOrder`、`TestGuardedSessionRequests`、`TestGuardedStartRollback` |
| 退避期间收到复核，或阻断时重复点击 | 复核不可替代取消，也不能释放已阻断会话 | `verify_during_recovery`、`pending_checks` |
| 计量丢失半字节舍入、计数归零和断帧 | 不足 50 ms 的增量仍计入累计字节，速率按整数纳秒四舍五入，计数回退不产生尖峰，历史最多 60 个样本。分片不影响最新完整值 | `metering_uses`、`fractional_rounding`、`traffic_is_independent`、`cloud_traffic`、`stream_samples` |
| 路由查询异常、单源响应与检测过期 | 全局、在线、非复核中、两处等于固定出口且不超过 90 秒才能显示一致。查询异常不能被当成 IPv6 不可用 | `dual_witness`、`exact_sampling`、`verification_schedule`、`route_properties`、`desktop_tests`，证明组 `ip` 和 `routes` |
| 核心控制接口早于监听就绪、状态码残缺 | 仅接受三位 2xx。等待配置生效并核实本机端口可连接。TUN 启用标志必须就绪，再检查系统路由 | `controller_responding`、`mismatched_listener`、`partial_and_malformed`、`tests/network.rs` |
| 确认失败后仍有连接、退出残留监听 | 核心切到拒绝后清除已建连接，新的请求不能回落到直连。父进程退出后释放监听 | `authenticated_http_connect`、`blocked_egress`、`tests/orphan.py` |
| 旧会话停止新会话 | 后台服务在锁内匹配调用者、所有者、核心 PID 和配置路径。仍兼容 Swift 的普通停止请求 | `src/helper.rs`、`ProxyEngine/helper_session_test.go` |
| 加密库写入失败或并发编辑 | 独占锁只允许单写者，异常密钥不覆盖旧内容，错误密钥和任意选定位翻转均拒绝 | `src/storage.rs` 的隔离存储测试 |
| ⌘N 误带旧配置、菜单栏丢草稿、断开时复制旧 IP | 新建与编辑隔离，菜单栏偏好切换不清空草稿，非在线状态不可复制旧出口 | `new_node_isolated`、`tray_settings`、`clipboard_actions` |
| 首屏按钮被压住、导航重叠 | 窗口受屏幕可用区限制。默认尺寸下主要控件在提示条上方，菜单面板作用于同一个主窗口 | `window_tests`、`launch_layout`、`menu_panel_dispatches` |
| 空同步后改选其他节点 | 固定出口丢失后，跨空列表和重启保持待选择。显式选中或新加节点才解除 | `lost_pin_never_redirects`，证明组 `selection` |
| 多个账号共享地址或修改 JSON 字段顺序 | 相同配置只保留一次，不同凭据、UUID、来源和固定 IP 互不合并 | `shared_endpoint_keeps_distinct_accounts` |
| WireGuard 地址与允许路由不一致 | 明确配置了允许路由且不含 IPv6 默认路由时阻止 IPv6。导入时校验预共享密钥 | `wireguard_allowed_families`，证明组 `wireguard` |
| 上游指向同一监听端口 | 拒绝映射成 IPv4 的等价回环写法，不启动本地代理 | `local_proxy_cannot_forward_to_itself` |
| 检查结果迟到和重连期间旧设备残留 | 环境检查只保留一个等待请求，忽略已过时的结果。重连清理旧设备，取消后不再启动 | `environment_refresh`、`recovery_retires`、`cancelling_during_backoff` |
| 有待处理的保存时请求退出 | 先完成保存再退出。失败保留表单、错误信息和原始文件 | `quitting_during_save`、`first_save_reopen` |
| 旧版数据与无效字段 | 旧节点库保留选择和设置。节点内容损坏时返回错误，非法端口不能截断成有效端口 | `damaged_legacy_node_data`、`previous_library_json` |
| 常规与紧凑窗口 | 顶部两卡等宽，高度一致，间隔 10 点，状态标题不折行。覆盖 6 个宽度、3 种模式、3 个状态 | `overview_cards_split` |
| 未能写入启动记录或无法确认旧核心已退出 | 取消新启动，保留还可能被使用的记录和套接字。再次确认身份后方可清理 | `TestStartMustRetainARecoveryRecord`、`TestUnconfirmedExitRetainsRecoveryData`、`TestUnknownIdentity` |
| 校验、交接和中继启动时收到取消 | 不能发布已取消的会话，不能在退出后重新拨号或递交旧数据 | `TestShutdownWhileValidating`、`TestCancelledControlHandoff`、`TestStopBeforeRelayReadiness`、`TestCancelledPacket` |
| 无上行流量时出现暂时性网络错误 | 受退避约束自动恢复，已替换连接的数据不能交给新会话 | `TestUDPRecoversInSilence`、`TestSilentRecoveryRespectsCooldown`、`TestUDPRecoveryDropsStalePackets` |
| 原生代理更改已写入但确认失败，或恢复过程中部分失败 | 留存原地址，无法确认恢复地址时不能启用，失败后可继续恢复 | `TestFailedPreferenceCommit`、`TestRestorePartialFailure`、`TestPartialProxyFailure` |
| 同一进程多次发送合法请求、空闲连接未关闭 | 每条消息独立检查大小。退出时中断空闲读取，不能删除替代文件 | `TestHelperPerRequestBudgetAndPromptShutdown`、`TestReplacementListener` |
| 恢复等待期间 PID 被复用 | 每次请求终止前重查进程启动时间和可执行路径。身份不明时不继续 | `TestGuardedRecoveryRechecksIdentityBeforeEscalation` |
| 恢复文件被替换、损坏或写入超限 | 读写限制一致，发布失败保留原文件。符号链接、非常规文件、过时的清理请求都不能覆盖有效记录 | `TestGuardedSnapshot`、`an_invalid_lock_file` |
| 授权和控制通道异常 | 使用临时套接字检查归属、读取上限、非法请求和交接时的路径变化 | `TestGuardedControlSocketHandoff`、`TestGuardedHelperFrames`、`tests/support/service.rs` |

## 证明和反例

`contract_facts` 直接运行产品的 Rust 判定，导出初始状态、状态转换、出口、配置规则、路由、来源替换和导入的有限观测表。Python 环境需有 `z3-solver`，本机验证版本为 4.15.4。先验证表的输入完整、同一输入的结果唯一，再对每个性质检查前提可满足，且不存在满足前提又违反结论的情况。

```sh
mkdir -p Build
(cd Mac && cargo run --locked --offline --no-default-features --example contract_facts) > Build/mac-facts.json
python3 Mac/quality/prove.py < Build/mac-facts.json > Build/mac-proofs.json
```

`proved` 列出通过的性质。`model.*` 是代号、历史长度、计算范围、容量、会话归属、匹配、窗口、重连预算与阻断保持的数学模型。其余结论限于导出表列出的输入类别。启动表枚举 96 种监听与模式组合，检查实际的 Rust 就绪判定。出口表用三个代表地址和缺失值，时间包含 90 秒两侧的纳秒边界。订阅表对两个地址分别枚举零、一、两个同名节点。规则表检查协议与模式组合生成的配置，不代表核心或系统对所有报文的实际执行结果。`witnesses` 保留旧规则或错误推断的反例。没有证明任意线程交错、任意输入、网络连续性或全部 macOS 行为。

## 性能

在 `Mac/` 中执行以下命令。网络核心必须是仓库内已准备好的 arm64 版。500 个回环连接需要足够的文件描述符。命令只在构建目录中生成独立基准程序，不会启用 TUN。

```sh
cargo build --locked --offline --release --bin yg-guard --example bench_nodes --example bench_search --example bench_traffic
dest="$(mktemp -d ../Build/bench.XXXXXXXX)"
cp target/release/yg-guard target/release/examples/bench_traffic "$dest/"
target/release/examples/bench_nodes > "$dest/nodes.csv"
target/release/examples/bench_search > "$dest/search.csv"
"$dest/bench_traffic" > "$dest/traffic.csv"
```

节点基准有 10、100、500、1000 四档，预热 3 次，取 31 个样本。重复导入单条节点分别测首项、中间项、末项。基准同时包含独立入口与共享入口的不同口令、UUID 和固定 IP。跨版比较要用同一份 `bench_nodes.rs`、相同桌面特性和工具链交替运行。不同工程复用 Cargo 缓存时，通过 `--message-format=json` 确认源文件与实际编译产物匹配，排除复用另一版二进制的结果。去重入库计时从已解析对象开始，粘贴导入包含解析与 UUID 分配，编码项额外包含 JSON 序列化。它们均不含钥匙串、磁盘同步或绘制。快照采用写时复制，后续修改仍会付出复制成本。

搜索按每 64 次操作计时，分别量首次匹配和相同条件的重复取页。流量测试在同一个核心、同一批活动连接上，比对已到达的两项计数与完整连接快照，每档预热一轮再采样九轮。两边都排除一秒的采样等待。结果只描述本机处理开销。

可对照 Rust 的 [Arc 写时复制语义](https://doc.rust-lang.org/stable/std/sync/struct.Arc.html#method.make_mut)、[Proptest 示例](https://github.com/proptest-rs/proptest)、Mihomo 的 [控制接口初始化](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/hub/hub.go)、[监听器配置](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/hub/executor/executor.go) 和 [流量计数接口](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/hub/route/server.go)。

特殊用途 IPv4 的处理对照 [IANA 地址登记表](https://www.iana.org/assignments/iana-ipv4-special-registry/iana-ipv4-special-registry.xhtml)。[单对端 WireGuard 实现](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/adapter/outbound/wireguard.go#L741-L754)会根据本地地址生成支持的地址族，编译配置时需同步处理允许的路由。等宽面板使用 [Zed 的 GPUI Grid](https://github.com/zed-industries/zed/blob/main/crates/gpui/examples/grid_layout.rs)。
