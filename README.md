# anytls-zig

`anytls-zig` 是面向 fancyss full 版本的 AnyTLS 客户端实验实现。

当前目标：

- 提供本地 SOCKS5 入站；
- 连接远端 AnyTLS 服务端；
- 支持 `anytls://password@host:port/?sni=name&insecure=1` URI；
- 用 Zig 0.15.2 生成小体积多平台二进制。

当前限制：

- 仅支持 TCP 代理，不支持 UDP/UoT；
- 默认复用同一上游的空闲 TLS/AnyTLS 会话，每条会话同一时间服务一个 SOCKS5 连接，复用时递增流 ID。优先选择较新会话，默认空闲超过 30 秒不再借出，每 6 秒清理一次，最少保留数为 0。可用 `-dr` 或 `--no-reuse` 做单连接对照。
- 本地连接和上游 TLS 由单一 I/O 线程通过 poll 转发，32 个工作线程共享空闲池。活动连接空闲时可以继续等待数据，阻塞的 socket 读写设有 10 秒超时。
- 默认 `--insecure` 关闭 CA 校验以兼容现有订阅节点；受 Zig TLS API 限制，带 SNI 时仍可能触发主机名校验，遇到证书主机名不匹配会自动退回不发送 SNI 重连；可用 `--verify` 启用系统 CA 校验和严格主机名校验。Linux 上启动时顺序读取 CA 文件，兼容没有 statx 的旧内核。
- 客户端按服务端下发的 padding scheme 分包，在新连接中发送新策略的 MD5 和认证填充。非法或超出资源限制的更新保留上一次有效策略。单包计划最多 128 步、最多 1 MiB，填充长度受 16 位帧长限制。
- 一次建连共用单调时钟期限，覆盖域名解析、IPv4/IPv6 TCP 尝试和 TLS 握手。普通流量继续使用独立的 I/O 超时。

| 可选 CLI 参数 | URI 参数 | 默认 | 范围 |
| --- | --- | --- | --- |
| `--no-reuse` | `disable-reuse=1` | 启用复用 | 关闭后每条连接独占会话 |
| `--dial-timeout` | `dial-timeout` | 10 秒 | 1–3600 秒 |
| `--idle-session-check-interval` | `idle-session-check-interval` | 6 秒 | 6–86400 秒 |
| `--idle-session-timeout` | `idle-session-timeout` | 30 秒 | 6–86400 秒 |
| `--min-idle-session` | `min-idle-session` | 0 | 0–32 条已有会话 |

时长接受整数秒，也可附加 `s`。保留数量仅作用于已经建立的健康连接。

常用命令：

```sh
anytls-zig --server-uri-file /tmp/anytls.uri -l 127.0.0.1:18081
curl -x socks5h://127.0.0.1:18081 http://www.google.com/generate_204
```


回环会话回归（需要 Python 3、OpenSSL 和本机架构的构建）：

```sh
python3 scripts/test-session.py ./zig-out/bin/anytls-zig
python3 scripts/test-deadline.py ./zig-out/bin/anytls-zig
```

该用例核对双向关闭后复用、流 ID 递增、旧流迟到帧隔离、心跳、上游断开重连及空闲过期。
