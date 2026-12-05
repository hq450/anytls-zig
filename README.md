# anytls-zig

`anytls-zig` 是面向 fancyss full 版本的 AnyTLS 客户端实验实现。

当前目标：

- 提供本地 SOCKS5 入站；
- 连接远端 AnyTLS 服务端；
- 支持 `anytls://password@host:port/?sni=name&insecure=1` URI；
- 用 Zig 0.15.2 生成小体积多平台二进制。

当前限制：

- 仅支持 TCP 代理，不支持 UDP/UoT；
- 默认复用同一上游的空闲 TLS/AnyTLS 会话，每条会话同一时间服务一个 SOCKS5 连接，复用时递增流 ID。优先选择较新会话，空闲超过 30 秒不再借出，每 6 秒清理一次，最少保留数为 0。可用 `-dr` 或 `--no-reuse` 做单连接对照。
- 本地连接和上游 TLS 由单一 I/O 线程通过 poll 转发，32 个工作线程共享空闲池。活动连接空闲时可以继续等待数据，阻塞的 socket 读写设有 10 秒超时。
- 默认 `--insecure` 关闭 CA 校验以兼容现有订阅节点；受 Zig TLS API 限制，带 SNI 时仍可能触发主机名校验，遇到证书主机名不匹配会自动退回不发送 SNI 重连；可用 `--verify` 启用系统 CA 校验和严格主机名校验。Linux 上启动时顺序读取 CA 文件，兼容没有 statx 的旧内核。
- 会解析但暂不应用服务端下发的 padding scheme 更新。

常用命令：

```sh
anytls-zig --server-uri-file /tmp/anytls.uri -l 127.0.0.1:18081
curl -x socks5h://127.0.0.1:18081 http://www.google.com/generate_204
```


回环会话回归（需要 Python 3、OpenSSL 和本机架构的构建）：

```sh
python3 scripts/test-session.py ./zig-out/bin/anytls-zig
```

该用例核对双向关闭后复用、流 ID 递增、旧流迟到帧隔离、心跳、上游断开重连及空闲过期。
