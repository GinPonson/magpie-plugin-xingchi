import Foundation
import Security

// 星驰 TLS 指纹桥。
// 星驰网关会检查 TLS ClientHello 指纹是否与官方客户端一致：官方 macOS Codex 用
// Apple SecureTransport（native-tls），而 Magpie 插件宿主 Bun 的 BoringSSL 指纹
// 会被 403 client_tls_fingerprint_mismatch。本进程监听本地明文 HTTP，把请求用
// SecureTransport 重新发到 https://api.xingchiapi.com，指纹与官方 Codex 一致。

let env = ProcessInfo.processInfo.environment
let listenPort = UInt16(env["XINGCHI_TLSBRIDGE_PORT"] ?? "18470") ?? 18470
let upstreamHost = "api.xingchiapi.com"

func parseProxy(_ raw: String) -> (host: String, port: UInt16)? {
    let s = raw.contains("://") ? raw : "http://\(raw)"
    guard let u = URL(string: s), let h = u.host, !h.isEmpty else { return nil }
    return (h, UInt16(u.port ?? 80))
}
let proxy: (host: String, port: UInt16)? =
    parseProxy(env["HTTPS_PROXY"] ?? env["https_proxy"] ?? "http://127.0.0.1:7890")

func logLine(_ message: String) {
    let formatter = DateFormatter()
    formatter.dateFormat = "yyyy-MM-dd HH:mm:ss"
    let line = "[\(formatter.string(from: Date()))] \(message)\n"
    if let data = line.data(using: .utf8) { FileHandle.standardError.write(data) }
}

final class SocketBox {
    let fd: Int32
    init(_ fd: Int32) { self.fd = fd }
}

// MARK: - Socket helpers

func tcpConnect(_ host: String, _ port: UInt16) -> Int32? {
    var hints = addrinfo()
    hints.ai_family = AF_UNSPEC
    hints.ai_socktype = SOCK_STREAM
    var result: UnsafeMutablePointer<addrinfo>? = nil
    guard getaddrinfo(host, String(port), &hints, &result) == 0, let first = result else { return nil }
    defer { freeaddrinfo(first) }
    var current: UnsafeMutablePointer<addrinfo>? = first
    while let ai = current {
        let fd = socket(ai.pointee.ai_family, ai.pointee.ai_socktype, ai.pointee.ai_protocol)
        if fd >= 0 {
            if connect(fd, ai.pointee.ai_addr, ai.pointee.ai_addrlen) == 0 {
                var one: Int32 = 1
                setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
                return fd
            }
            close(fd)
        }
        current = ai.pointee.ai_next
    }
    return nil
}

func sendAll(_ fd: Int32, _ data: Data) -> Bool {
    return data.withUnsafeBytes { (raw: UnsafeRawBufferPointer) -> Bool in
        guard let base = raw.baseAddress else { return true }
        var offset = 0
        while offset < raw.count {
            let n = send(fd, base + offset, raw.count - offset, 0)
            if n <= 0 {
                if errno == EINTR { continue }
                return false
            }
            offset += n
        }
        return true
    }
}

func recvSome(_ fd: Int32, _ size: Int = 65536) -> Data? {
    var buf = [UInt8](repeating: 0, count: size)
    let n = recv(fd, &buf, size, 0)
    if n <= 0 { return nil }
    return Data(buf[0..<n])
}

// MARK: - SecureTransport IO callbacks

func stRead(_ conn: UnsafeRawPointer, _ data: UnsafeMutableRawPointer, _ len: UnsafeMutablePointer<Int>) -> OSStatus {
    // SecureTransport 要求 read 回调一次把请求的字节填满（或报 WouldBlock），
    // 否则部分读取会让 SSLHandshake 直接失败（OSStatus -50）。
    let box = Unmanaged<SocketBox>.fromOpaque(conn).takeUnretainedValue()
    let want = len.pointee
    var got = 0
    while got < want {
        let n = recv(box.fd, data + got, want - got, 0)
        if n < 0 {
            if errno == EINTR { continue }
            if errno == EAGAIN || errno == EWOULDBLOCK { break }
            return got > 0 ? noErr : OSStatus(-36)
        }
        if n == 0 { break }
        got += n
    }
    if got == 0 { return errSSLClosedGraceful }
    len.pointee = got
    return noErr
}

func stWrite(_ conn: UnsafeRawPointer, _ data: UnsafeRawPointer, _ len: UnsafeMutablePointer<Int>) -> OSStatus {
    let box = Unmanaged<SocketBox>.fromOpaque(conn).takeUnretainedValue()
    let want = len.pointee
    var sent = 0
    while sent < want {
        let n = send(box.fd, data + sent, want - sent, 0)
        if n < 0 {
            if errno == EINTR { continue }
            len.pointee = sent
            return sent > 0 ? noErr : OSStatus(-36)
        }
        sent += n
    }
    len.pointee = sent
    return noErr
}

// MARK: - Upstream connection (proxy CONNECT + SecureTransport TLS)

struct Upstream {
    let fd: Int32
    let ctx: SSLContext
    let box: SocketBox
}

func openUpstream() -> Upstream? {
    var fd: Int32
    if let p = proxy {
        guard let pfd = tcpConnect(p.host, p.port) else { return nil }
        let connectReq = "CONNECT \(upstreamHost):443 HTTP/1.1\r\nHost: \(upstreamHost):443\r\n\r\n"
        guard sendAll(pfd, Data(connectReq.utf8)) else { close(pfd); return nil }
        var head = Data()
        let marker = Data("\r\n\r\n".utf8)
        while head.range(of: marker) == nil {
            guard let chunk = recvSome(pfd, 4096) else { close(pfd); return nil }
            head.append(chunk)
            if head.count > 65536 { close(pfd); return nil }
        }
        let headText = String(data: head, encoding: .utf8) ?? ""
        if !headText.hasPrefix("HTTP/1.1 200") && !headText.hasPrefix("HTTP/1.0 200") {
            logLine("proxy CONNECT refused: \(headText.prefix(80))")
            close(pfd)
            return nil
        }
        fd = pfd
    } else {
        guard let dfd = tcpConnect(upstreamHost, 443) else { return nil }
        fd = dfd
    }

    guard let ctx = SSLCreateContext(nil, .clientSide, .streamType) else { close(fd); return nil }
    let box = SocketBox(fd)
    let boxPtr = Unmanaged.passRetained(box).toOpaque()
    SSLSetConnection(ctx, UnsafeRawPointer(boxPtr))
    SSLSetIOFuncs(ctx, stRead, stWrite)
    _ = upstreamHost.withCString { SSLSetPeerDomainName(ctx, $0, strlen($0)) }

    var status: OSStatus = noErr
    var iterations = 0
    repeat {
        status = SSLHandshake(ctx)
        iterations += 1
        if status == errSSLWouldBlock { usleep(2000) }
    } while status == errSSLWouldBlock && iterations < 2000

    if status != noErr {
        logLine("TLS handshake failed: \(status)")
        SSLClose(ctx)
        Unmanaged<SocketBox>.fromOpaque(UnsafeRawPointer(boxPtr)).release()
        close(fd)
        return nil
    }
    return Upstream(fd: fd, ctx: ctx, box: box)
}

func closeUpstream(_ up: Upstream) {
    SSLClose(up.ctx)
    Unmanaged.passUnretained(up.box).release()
    close(up.fd)
}

// MARK: - HTTP helpers

func readRequest(_ fd: Int32) -> (head: String, body: Data)? {
    var buf = Data()
    let marker = Data("\r\n\r\n".utf8)
    while buf.range(of: marker) == nil {
        guard let chunk = recvSome(fd) else { return nil }
        buf.append(chunk)
        if buf.count > 512 * 1024 { return nil }
    }
    let end = buf.range(of: marker)!
    let head = String(data: buf.subdata(in: 0..<end.lowerBound), encoding: .utf8) ?? ""
    var rest = buf.subdata(in: end.upperBound..<buf.count)

    var contentLength: Int? = nil
    var chunked = false
    for line in head.components(separatedBy: "\r\n").dropFirst() {
        let lower = line.lowercased()
        if lower.hasPrefix("content-length:") {
            contentLength = Int(line.split(separator: ":", maxSplits: 1)[1].trimmingCharacters(in: .whitespaces))
        } else if lower.hasPrefix("transfer-encoding:") && lower.contains("chunked") {
            chunked = true
        }
    }

    if chunked {
        // 读取并解码 chunked 请求体（插件/Bun 的请求一般是 Content-Length，这里做兼容）
        var out = Data()
        var pos = 0
        while true {
            while buf.range(of: Data("\r\n".utf8), options: [], in: pos..<buf.count) == nil {
                guard let chunk = recvSome(fd) else { return nil }
                buf.append(chunk)
            }
            let lineEnd = buf.range(of: Data("\r\n".utf8), options: [], in: pos..<buf.count)!
            let line = String(data: buf.subdata(in: pos..<lineEnd.lowerBound), encoding: .utf8) ?? ""
            pos = lineEnd.upperBound
            let sizeText = (line.split(separator: ";").first.map(String.init) ?? "").trimmingCharacters(in: .whitespaces)
            guard let size = Int(sizeText, radix: 16), size >= 0 else { return nil }
            if size == 0 {
                // 吃掉末尾的 CRLF（以及可能的 trailer）
                while buf.count < pos + 2 {
                    guard let chunk = recvSome(fd) else { break }
                    buf.append(chunk)
                }
                return (head, out)
            }
            while buf.count < pos + size + 2 {
                guard let chunk = recvSome(fd) else { return nil }
                buf.append(chunk)
            }
            out.append(buf.subdata(in: pos..<pos + size))
            pos += size + 2
        }
    }

    if let need = contentLength, need > 0 {
        while rest.count < need {
            guard let chunk = recvSome(fd) else { break }
            rest.append(chunk)
        }
        if rest.count > need { rest = rest.subdata(in: 0..<need) }
    } else {
        rest = Data()
    }
    return (head, rest)
}

// MARK: - Request handling

func handleClient(_ cfd: Int32) {
    defer { close(cfd) }
    guard let (head, body) = readRequest(cfd) else { return }
    let lines = head.components(separatedBy: "\r\n")
    guard let requestLine = lines.first else { return }
    let parts = requestLine.split(separator: " ", maxSplits: 2).map(String.init)
    guard parts.count == 3 else { return }
    let method = parts[0]
    var target = parts[1]
    if let u = URL(string: target), let scheme = u.scheme, scheme == "http" {
        target = u.path + (u.query.map { "?" + $0 } ?? "")
    }
    guard target.hasPrefix("/") else { return }

    // 只做本机桥：只接受发往星驰 API 的路径
    guard target.hasPrefix("/v1/") || target.hasPrefix("/api/v1/") else {
        let resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        _ = sendAll(cfd, Data(resp.utf8))
        return
    }

    var headerLines: [String] = []
    for line in lines.dropFirst() {
        if line.isEmpty { continue }
        let lower = line.lowercased()
        if lower.hasPrefix("host:") || lower.hasPrefix("connection:") || lower.hasPrefix("proxy-connection:") ||
            lower.hasPrefix("content-length:") || lower.hasPrefix("transfer-encoding:") { continue }
        headerLines.append(line)
    }

    var request = "\(method) \(target) HTTP/1.1\r\nHost: \(upstreamHost)\r\n"
    for line in headerLines { request += line + "\r\n" }
    if !body.isEmpty || method == "POST" || method == "PUT" { request += "Content-Length: \(body.count)\r\n" }
    request += "Connection: close\r\n\r\n"
    var requestData = Data(request.utf8)
    requestData.append(body)

    var up: Upstream? = nil
    for attempt in 1...3 {
        if let opened = openUpstream() { up = opened; break }
        logLine("open upstream failed (attempt \(attempt)) for \(method) \(target)")
        usleep(300 * 1000)
    }
    guard let upstream = up else {
        let resp = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        _ = sendAll(cfd, Data(resp.utf8))
        return
    }
    defer { closeUpstream(upstream) }

    // 写请求
    var written = 0
    var writeFailed = false
    while written < requestData.count {
        var n = 0
        let st = requestData.withUnsafeBytes { (raw: UnsafeRawBufferPointer) -> OSStatus in
            SSLWrite(upstream.ctx, raw.baseAddress! + written, requestData.count - written, &n)
        }
        if st != noErr && st != errSSLWouldBlock { writeFailed = true; break }
        if n == 0 && st == errSSLWouldBlock { usleep(1000) }
        written += n
    }
    if writeFailed { return }

    // 读响应并原样透传给本地客户端
    let bufSize = 65536
    let buf = UnsafeMutablePointer<UInt8>.allocate(capacity: bufSize)
    defer { buf.deallocate() }
    var total = 0
    while true {
        var n = 0
        let st = SSLRead(upstream.ctx, buf, bufSize, &n)
        if n > 0 {
            let data = Data(bytes: buf, count: n)
            if !sendAll(cfd, data) { break }
            total += n
        }
        if st == errSSLClosedGraceful || st == errSSLClosedNoNotify || st == errSSLClosedAbort { break }
        if st != noErr && st != errSSLWouldBlock { break }
        if st == errSSLWouldBlock && n == 0 {
            // 阻塞 socket 下不该出现；防止空转
            usleep(1000)
        }
    }
    logLine("\(method) \(target) -> \(total) bytes")
}

// MARK: - Server loop

signal(SIGPIPE, SIG_IGN)

var listenFd = socket(AF_INET, SOCK_STREAM, 0)
var reuse: Int32 = 1
setsockopt(listenFd, SOL_SOCKET, SO_REUSEADDR, &reuse, socklen_t(MemoryLayout<Int32>.size))
var addr = sockaddr_in()
addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
addr.sin_family = sa_family_t(AF_INET)
addr.sin_port = listenPort.bigEndian
addr.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))
let bindRC = withUnsafePointer(to: &addr) {
    $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(listenFd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
}
if bindRC != 0 {
    logLine("bind 127.0.0.1:\(listenPort) failed: \(errno)")
    exit(1)
}
if listen(listenFd, 128) != 0 {
    logLine("listen failed: \(errno)")
    exit(1)
}
logLine("xingchi TLS bridge listening on 127.0.0.1:\(listenPort), upstream=\(upstreamHost), proxy=\(proxy.map { "\($0.host):\($0.port)" } ?? "direct")")

let queue = DispatchQueue(label: "xingchi.tlsbridge", attributes: .concurrent)
while true {
    let cfd = accept(listenFd, nil, nil)
    if cfd < 0 { if errno == EINTR { continue }; usleep(10000); continue }
    var one: Int32 = 1
    setsockopt(cfd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
    queue.async { handleClient(cfd) }
}
