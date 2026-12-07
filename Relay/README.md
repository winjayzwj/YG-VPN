# Japan01 WireGuard SSH 中继

此路径供这台 Mac 在没有可用 IPv6 直连的网络中手动回退。当前 Japan 01 通过东京服务器的 IPv6 地址直接使用 WireGuard UDP。中继配置对应原 IPv4 endpoint `<SERVER_IPV4>:51820`（示例 `203.0.113.10:51820`）。

Mac 上的配置位于 `~/Library/Application Support/YG VPN/Relay/Japan01/relay.json`。目录权限为 `0700`，配置、专用身份和固定主机密钥文件为 `0600`。选择节点时同时匹配原始 `endpoint` 和 `serverPublicKey`，再将 `host`、`user`、`identityFile`、`knownHostsFile` 交给 `setupRelay(ctx, cfg)`。

成功返回后，把本次 WireGuard 会话的 peer endpoint 设为返回的 loopback 地址，会话结束时调用 `stop()`。中继以本进程持有的 IPv4 UDP 套接字校验第一个握手来源，并锁定其地址和端口。重建 WireGuard 设备或更换源端口时，重新建立中继会话。

Japan01 使用现有 sshd 和系统账号 `ygwgrelay`，账号密码已锁定。登录 shell 和唯一公钥的强制命令均为 `/usr/local/libexec/yg-wg-relay`。脚本由 root 安装为 `0755`，仅依赖系统 Python 3。root 管理 `/var/lib/ygwgrelay/.ssh/authorized_keys`，唯一公钥行使用 `restrict,command="/usr/local/libexec/yg-wg-relay"`。脚本拒绝客户端指定的命令，每个会话只连接一个目的地为 `127.0.0.1:51820` 的 UDP socket。

标准输入和标准输出均使用两字节大端长度加一个 UDP 数据报，长度范围为 1 至 65507 字节。脚本连接 UDP socket 后，在标准错误写入一行 `YG-WG-RELAY/1 READY`。完整帧之间收到 EOF 时正常退出，非法长度或截断帧以状态 2 退出。

在本机验证专用身份和固定命令，可执行：

```sh
relay_dir="$HOME/Library/Application Support/YG VPN/Relay/Japan01"
/usr/bin/ssh -F /dev/null -Tax -e none \
  -o BatchMode=yes -o IdentitiesOnly=yes -o IdentityAgent=none \
  -o PreferredAuthentications=publickey -o StrictHostKeyChecking=yes \
  -o "IdentityFile=\"$relay_dir/id_ed25519\"" \
  -o "UserKnownHostsFile=\"$relay_dir/known_hosts\"" \
  -o GlobalKnownHostsFile=/dev/null -o UpdateHostKeys=no \
  -o ClearAllForwardings=yes -o ProxyCommand=none -o ProxyJump=none \
  -o ControlPath=none ygwgrelay@203.0.113.10 </dev/null
```

预期看到就绪行，退出码为 0。实际隧道验收以 Mac 收到并验证 Japan01 的 WireGuard 握手应答为准。
