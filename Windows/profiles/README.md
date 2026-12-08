# 节点导入与导出

| 操作 | 输入 | 结果 |
| --- | --- | --- |
| 批量拆分 | Clash YAML | `SplitNodes` 按列表顺序为每个独立的静态代理生成一份 v1 `.ygnode`。随后按 provider 名称顺序处理 inline provider 的本地节点。 |
| 导出当前节点 | wg-quick `.conf`、单节点 YAML 或已有 `.ygnode` | `ExportNode` 生成 macOS 和 Windows 可读的节点包。传入空名称会保留已有名称，传入非空名称会覆盖显示名称。 |
| 保留完整订阅 | 带远程 provider、策略组选择、链式代理或分流规则的配置 | 保留原始 `.yaml` 可继续刷新 provider、选择代理组和执行订阅规则。批量拆分适合单独使用其中的静态节点。 |

`NamedNode.Groups` 提供可离线确定的直接所属组，`NamedNode.Provider` 标记 inline provider 来源。节点包 v1 没有订阅分组字段。批量导入界面可将这些字段另存到本机节点库。依赖其他代理拨号的节点无法独立工作，拆分会返回错误，整批不产生结果。

导出的文件包含原节点的代理密码、WireGuard 密钥和预共享密钥。调用方应仅在用户明确导出时交付文件。`NamedNode.Data` 已排除在普通 JSON 序列化之外。SSH 中继保留主机、用户和端口，凭据文件由目标设备配置。

wg-quick 导入和导出目前支持一个 `[Peer]`。Windows 的桥接计划只描述一个远端地址和一个本地端口，遇到多个 peer 会明确报错。已有 Clash WireGuard 节点中的原生 `peers` 列表按代理选项处理。
