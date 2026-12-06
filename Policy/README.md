# YG 离线 Clash 规则快照适配器

当前 YG VPN 主链路已由内置独立开源 `yg-mihomo` 与 [YGRuleEngine.swift](../App/YGRuleEngine.swift) 承担，旧版 `policy-front` 实时进程桥接已退役移除。

本目录仅保留 `clash_policy.rb`，供「设置 → 高级 → 导入 Clash 规则」**按需一次性只读提取**本机 Clash Party 的规则（`~/Library/Application Support/mihomo-party/work/config.yaml`），清洗掉所有代理节点、密钥和订阅地址后，固化保存为本地离线快照：

- 离线快照路径：`~/Library/Application Support/YG VPN/Policy/clash-snapshot.json`
- 规则执行引擎：直接由内置 `yg-mihomo` 离线执行，导入后不再依赖 Clash Party 运行。
- `test_clash_policy.rb`：用于离线回归验证规则提取器本身的解析行为。
