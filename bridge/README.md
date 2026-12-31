# xingchi-tlsbridge

星驰网关会校验 TLS ClientHello 指纹是否与其放行的官方客户端一致。官方 macOS Codex 走
Apple SecureTransport（TLS 指纹 JA3 `a4c68b65b20c06a81396cba4fc47a83b`），而 Magpie
插件宿主（Bun）的 TLS 栈指纹不同，所以经 Magpie 调 `xingchi/*` 会一直 403
`client_tls_fingerprint_mismatch`。

本目录是一个最小本地桥：监听 `127.0.0.1:18470` 的明文 HTTP，经 `HTTPS_PROXY`
（默认 `http://127.0.0.1:7890`）CONNECT 后，用 macOS 的 SecureTransport 把请求发到
`https://api.xingchiapi.com`。插件端在 `tlsBridge` 选项非空时把发往星驰 API 的请求
改投到这里，并在第一次请求前按需拉起桥进程（`tls-bridge.mjs`），因此不需要
launchd / 开机启动项。

- 架构：`xingchi-tlsbridge` 是通用二进制（`x86_64` + `arm64`），Intel 与 Apple Silicon 的 Mac 都直接可用。
- 构建：`./build.sh`（要求已装 Xcode Command Line Tools；分别编译两个架构后用 `lipo` 合并，最低部署版本 macOS 12.0）。
- 环境变量：`XINGCHI_TLSBRIDGE_PORT`（默认 18470）、`HTTPS_PROXY`（默认 127.0.0.1:7890）。
- 日志：`~/Library/Logs/xingchi-tlsbridge.log`（由插件拉起时）。
- 插件选项：`tlsBridge`（默认 `http://127.0.0.1:18470`，设为 `""` 或缺省则不启用、直连星驰）。
- 说明：SecureTransport 已在 macOS 标记为弃用但仍可用；桥只接受 `/v1/` 与 `/api/v1/` 路径。
