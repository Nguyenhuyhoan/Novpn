import Darwin
import Foundation
import UIKit

// MARK: - Logging

final class ProbeLog {
    static let shared = ProbeLog()

    private let lock = NSLock()
    private var buffer = ""
    private var running = false
    let fileURL: URL? = FileManager.default
        .urls(for: .documentDirectory, in: .userDomainMask)
        .first?
        .appendingPathComponent("probe.txt")
    weak var textView: UITextView?
    var onRunningStateChanged: ((Bool) -> Void)?

    var isRunning: Bool {
        lock.lock()
        defer { lock.unlock() }
        return running
    }

    func beginRunIfIdle() -> Bool {
        lock.lock()
        if running {
            lock.unlock()
            return false
        }
        running = true
        buffer = ""
        lock.unlock()
        if let fileURL {
            try? Data().write(to: fileURL, options: .atomic)
        }
        DispatchQueue.main.async { [weak self] in
            self?.textView?.text = ""
            self?.onRunningStateChanged?(true)
        }
        return true
    }

    func finishRun() {
        lock.lock()
        running = false
        let finalText = buffer
        lock.unlock()
        if let fileURL {
            try? Data(finalText.utf8).write(to: fileURL, options: .atomic)
        }
        DispatchQueue.main.async { [weak self] in
            guard let self else { return }
            self.textView?.text = finalText
            self.onRunningStateChanged?(false)
        }
    }

    func snapshot() -> String {
        lock.lock()
        defer { lock.unlock() }
        return buffer
    }

    func log(_ line: String) {
        let entry = line + "\n"
        lock.lock()
        buffer += entry
        let snapshot = buffer
        lock.unlock()
        if let fileURL {
            try? Data(snapshot.utf8).write(to: fileURL, options: .atomic)
        }
        DispatchQueue.main.async { [weak self] in
            guard let self, let view = self.textView else { return }
            view.text = snapshot
            let end = NSRange(location: (snapshot as NSString).length, length: 0)
            view.scrollRangeToVisible(end)
        }
    }
}

// MARK: - Interface scanning

struct InterfaceAddress {
    let name: String
    let family: Int32
    let ip: String
    let netmask: String?
    let flags: UInt32
    let scopeID: UInt32

    var isUp: Bool { flags & UInt32(IFF_UP) != 0 }
    var isRunning: Bool { flags & UInt32(IFF_RUNNING) != 0 }
    var isLoopback: Bool { flags & UInt32(IFF_LOOPBACK) != 0 }
    var isPointToPoint: Bool { flags & UInt32(IFF_POINTOPOINT) != 0 }
    var isCellular: Bool { name.hasPrefix("pdp") }
    var isTunnel: Bool { name.hasPrefix("utun") || name.hasPrefix("ipsec") }
    var isHotspotBridge: Bool { name.hasPrefix("bridge") }

    var roleTag: String {
        if name == "en0" { return "wifi" }
        if isHotspotBridge { return "hotspot-bridge" }
        if isCellular { return "cellular" }
        if isTunnel { return "tunnel" }
        if isLoopback { return "loopback" }
        return "other"
    }
}

func flagDescription(_ flags: UInt32) -> String {
    var names: [String] = []
    if flags & UInt32(IFF_UP) != 0 { names.append("UP") }
    if flags & UInt32(IFF_RUNNING) != 0 { names.append("RUNNING") }
    if flags & UInt32(IFF_LOOPBACK) != 0 { names.append("LOOPBACK") }
    if flags & UInt32(IFF_POINTOPOINT) != 0 { names.append("POINTOPOINT") }
    if flags & UInt32(IFF_BROADCAST) != 0 { names.append("BROADCAST") }
    if flags & UInt32(IFF_MULTICAST) != 0 { names.append("MULTICAST") }
    return names.joined(separator: "|")
}

/// Safely copies a BSD `sockaddr` (which may be unaligned or truncated for
/// `ifa_netmask`) into a zero-initialized typed socket address struct.
private func copySockaddr<T>(_ source: UnsafePointer<sockaddr>, as type: T.Type) -> T? {
    let saLen = Int(source.pointee.sa_len)
    guard saLen > 0 else { return nil }
    let value = UnsafeMutablePointer<T>.allocate(capacity: 1)
    defer { value.deallocate() }
    memset(value, 0, MemoryLayout<T>.size)
    let copyCount = min(saLen, MemoryLayout<T>.size)
    memcpy(value, source, copyCount)
    return value.pointee
}

/// Extracts Darwin's KAME embedded scope ID from link-local IPv6 addresses
/// (`fe80::/10` / `ff02::/16`) and clears bytes 2..3 so `inet_ntop` emits
/// canonical IPv6 text rather than `fe80:<scope>::...`.
private func normalizeIPv6Address(_ rawAddress: in6_addr, scopeID: UInt32, interfaceName: String?) -> (in6_addr, UInt32) {
    var addr = rawAddress
    var resolvedScope = scopeID
    withUnsafeMutableBytes(of: &addr) { bytes in
        guard bytes.count == 16 else { return }
        let isLinkLocal = bytes[0] == 0xFE && (bytes[1] & 0xC0) == 0x80
        let isLinkLocalMulticast = bytes[0] == 0xFF && (bytes[1] & 0x0F) == 0x02
        if isLinkLocal || isLinkLocalMulticast {
            let embedded = (UInt32(bytes[2]) << 8) | UInt32(bytes[3])
            if resolvedScope == 0, embedded != 0 {
                resolvedScope = embedded
            }
            bytes[2] = 0
            bytes[3] = 0
            if resolvedScope == 0, let interfaceName {
                resolvedScope = if_nametoindex(interfaceName)
            }
        }
    }
    return (addr, resolvedScope)
}

func readInterfaces() -> [InterfaceAddress] {
    var result: [InterfaceAddress] = []
    var ifap: UnsafeMutablePointer<ifaddrs>?
    guard getifaddrs(&ifap) == 0, let first = ifap else { return result }
    defer { freeifaddrs(ifap) }
    var cursor: UnsafeMutablePointer<ifaddrs>? = first
    while let pointer = cursor {
        let entry = pointer.pointee
        defer { cursor = entry.ifa_next }
        guard let addr = entry.ifa_addr else { continue }
        let family = Int32(addr.pointee.sa_family)
        let name = String(cString: entry.ifa_name)
        let flags = entry.ifa_flags

        if family == AF_INET {
            guard Int(addr.pointee.sa_len) >= MemoryLayout<sockaddr_in>.size,
                  let sin = copySockaddr(addr, as: sockaddr_in.self) else { continue }
            var raw = sin.sin_addr
            var text = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
            guard inet_ntop(AF_INET, &raw, &text, socklen_t(text.count)) != nil else { continue }
            var mask: String?
            if let maskPointer = entry.ifa_netmask,
               let maskSin = copySockaddr(maskPointer, as: sockaddr_in.self) {
                var maskRaw = maskSin.sin_addr
                var maskText = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                if inet_ntop(AF_INET, &maskRaw, &maskText, socklen_t(maskText.count)) != nil {
                    mask = String(cString: maskText)
                }
            }
            result.append(InterfaceAddress(
                name: name,
                family: family,
                ip: String(cString: text),
                netmask: mask,
                flags: flags,
                scopeID: 0
            ))
        } else if family == AF_INET6 {
            guard Int(addr.pointee.sa_len) >= MemoryLayout<sockaddr_in6>.size,
                  let sin6 = copySockaddr(addr, as: sockaddr_in6.self) else { continue }
            let normalized = normalizeIPv6Address(sin6.sin6_addr, scopeID: sin6.sin6_scope_id, interfaceName: name)
            var raw = normalized.0
            var text = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
            guard inet_ntop(AF_INET6, &raw, &text, socklen_t(text.count)) != nil else { continue }
            var mask: String?
            if let maskPointer = entry.ifa_netmask,
               let maskSin6 = copySockaddr(maskPointer, as: sockaddr_in6.self) {
                var maskRaw = maskSin6.sin6_addr
                var maskText = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
                if inet_ntop(AF_INET6, &maskRaw, &maskText, socklen_t(maskText.count)) != nil {
                    mask = String(cString: maskText)
                }
            }
            result.append(InterfaceAddress(
                name: name,
                family: family,
                ip: String(cString: text),
                netmask: mask,
                flags: flags,
                scopeID: normalized.1
            ))
        }
    }
    return result
}

// MARK: - Local echo listener

final class EchoListener {
    private var fd: Int32 = -1
    private(set) var port: UInt16 = 0
    private var stopped = false
    private let stateLock = NSLock()
    private let loopGroup = DispatchGroup()

    init(family: Int32) {
        let socketFD = socket(family, SOCK_STREAM, 0)
        guard socketFD >= 0 else {
            ProbeLog.shared.log("listener socket(family=\(family)) failed errno=\(errno)")
            return
        }
        var reuse: Int32 = 1
        setsockopt(socketFD, SOL_SOCKET, SO_REUSEADDR, &reuse, socklen_t(MemoryLayout<Int32>.size))

        if family == AF_INET6 {
            var off: Int32 = 0
            setsockopt(socketFD, IPPROTO_IPV6, IPV6_V6ONLY, &off, socklen_t(MemoryLayout<Int32>.size))
            var address = sockaddr_in6()
            address.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
            address.sin6_family = sa_family_t(AF_INET6)
            address.sin6_port = 0
            address.sin6_addr = in6addr_any
            let rc = withUnsafePointer(to: &address) { pointer in
                pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    bind(socketFD, $0, socklen_t(MemoryLayout<sockaddr_in6>.size))
                }
            }
            guard rc == 0, listen(socketFD, 32) == 0 else {
                ProbeLog.shared.log("listener6 bind/listen errno=\(errno)")
                close(socketFD)
                return
            }
            var bound = sockaddr_in6()
            var length = socklen_t(MemoryLayout<sockaddr_in6>.size)
            _ = withUnsafeMutablePointer(to: &bound) { pointer in
                pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(socketFD, $0, &length) }
            }
            port = UInt16(bigEndian: bound.sin6_port)
        } else {
            var address = sockaddr_in()
            address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            address.sin_family = sa_family_t(AF_INET)
            address.sin_port = 0
            address.sin_addr.s_addr = INADDR_ANY
            let rc = withUnsafePointer(to: &address) { pointer in
                pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    bind(socketFD, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
            guard rc == 0, listen(socketFD, 32) == 0 else {
                ProbeLog.shared.log("listener4 bind/listen errno=\(errno)")
                close(socketFD)
                return
            }
            var bound = sockaddr_in()
            var length = socklen_t(MemoryLayout<sockaddr_in>.size)
            _ = withUnsafeMutablePointer(to: &bound) { pointer in
                pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(socketFD, $0, &length) }
            }
            port = UInt16(bigEndian: bound.sin_port)
        }

        fd = socketFD
        ProbeLog.shared.log("listener family=\(family == AF_INET6 ? "AF_INET6" : "AF_INET") port=\(port)")
        loopGroup.enter()
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            defer { self?.loopGroup.leave() }
            self?.acceptLoop(listenFD: socketFD, family: family)
        }
    }

    private func isStopped() -> Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return stopped
    }

    private func acceptLoop(listenFD: Int32, family: Int32) {
        while !isStopped() {
            var descriptor = pollfd(fd: listenFD, events: Int16(POLLIN), revents: 0)
            let polled = poll(&descriptor, 1, 50)
            if polled <= 0 { continue }
            if (descriptor.revents & Int16(POLLNVAL | POLLERR)) != 0 { break }
            if isStopped() { break }

            let client: Int32
            if family == AF_INET6 {
                var peer = sockaddr_in6()
                var length = socklen_t(MemoryLayout<sockaddr_in6>.size)
                client = withUnsafeMutablePointer(to: &peer) { pointer in
                    pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { accept(listenFD, $0, &length) }
                }
            } else {
                var peer = sockaddr_in()
                var length = socklen_t(MemoryLayout<sockaddr_in>.size)
                client = withUnsafeMutablePointer(to: &peer) { pointer in
                    pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { accept(listenFD, $0, &length) }
                }
            }
            if client >= 0 {
                serve(client)
            }
        }
    }

    private func serve(_ client: Int32) {
        defer { close(client) }
        var noSigPipe: Int32 = 1
        setsockopt(client, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))
        var timeout = timeval(tv_sec: 0, tv_usec: 400_000)
        setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(client, SOL_SOCKET, SO_SNDTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
        var bytes = [UInt8](repeating: 0, count: 64)
        let count = recv(client, &bytes, bytes.count, 0)
        if count > 0 {
            _ = "PONG".withCString { Darwin.send(client, $0, 4, 0) }
        }
    }

    func stop() {
        let fdToClose: Int32
        stateLock.lock()
        if stopped || fd < 0 {
            stateLock.unlock()
            return
        }
        stopped = true
        fdToClose = fd
        fd = -1
        stateLock.unlock()

        _ = shutdown(fdToClose, SHUT_RDWR)
        loopGroup.wait()
        close(fdToClose)
    }

    deinit {
        stop()
    }
}

// MARK: - Socket diagnostics

enum SocketKind {
    case ipv4
    case ipv6Mapped
    case ipv6
}

enum ResponseMode {
    case connectOnly
    case rawEcho
    case lockdownFramed
}

func formatSocketAddress(_ storage: sockaddr_storage) -> String {
    let family = Int32(storage.ss_family)
    if family == AF_INET {
        var sin = sockaddr_in()
        withUnsafeBytes(of: storage) { raw in
            guard raw.count >= MemoryLayout<sockaddr_in>.size else { return }
            withUnsafeMutableBytes(of: &sin) { dst in
                dst.copyBytes(from: raw.prefix(MemoryLayout<sockaddr_in>.size))
            }
        }
        var rawAddr = sin.sin_addr
        var text = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
        _ = inet_ntop(AF_INET, &rawAddr, &text, socklen_t(text.count))
        return "\(String(cString: text)):\(UInt16(bigEndian: sin.sin_port))"
    }
    if family == AF_INET6 {
        var sin6 = sockaddr_in6()
        withUnsafeBytes(of: storage) { raw in
            guard raw.count >= MemoryLayout<sockaddr_in6>.size else { return }
            withUnsafeMutableBytes(of: &sin6) { dst in
                dst.copyBytes(from: raw.prefix(MemoryLayout<sockaddr_in6>.size))
            }
        }
        let normalized = normalizeIPv6Address(sin6.sin6_addr, scopeID: sin6.sin6_scope_id, interfaceName: nil)
        var rawAddr = normalized.0
        var text = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        _ = inet_ntop(AF_INET6, &rawAddr, &text, socklen_t(text.count))
        let scopeSuffix = normalized.1 != 0 ? "%\(normalized.1)" : ""
        return "[\(String(cString: text))\(scopeSuffix)]:\(UInt16(bigEndian: sin6.sin6_port))"
    }
    return "family=\(family)"
}

func socketAddressName(_ fd: Int32, peer: Bool) -> String {
    var storage = sockaddr_storage()
    var length = socklen_t(MemoryLayout<sockaddr_storage>.size)
    let rc = withUnsafeMutablePointer(to: &storage) { pointer in
        pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { address in
            peer ? getpeername(fd, address, &length) : getsockname(fd, address, &length)
        }
    }
    return rc == 0 ? formatSocketAddress(storage) : "?"
}

private func sendAll(_ fd: Int32, data: Data, timeoutMs: Int32) -> (ok: Bool, err: Int32) {
    let deadline = ProcessInfo.processInfo.systemUptime + Double(max(1, timeoutMs)) / 1000.0
    var offset = 0
    return data.withUnsafeBytes { raw -> (Bool, Int32) in
        guard let base = raw.baseAddress else { return (true, 0) }
        while offset < data.count {
            let written = Darwin.send(fd, base.advanced(by: offset), data.count - offset, 0)
            if written > 0 {
                offset += written
                continue
            }
            let err = errno
            if err == EINTR { continue }
            if err == EAGAIN || err == EWOULDBLOCK {
                let remainingMs = Int32(max(1, Int((deadline - ProcessInfo.processInfo.systemUptime) * 1000.0)))
                if ProcessInfo.processInfo.systemUptime >= deadline {
                    return (false, ETIMEDOUT)
                }
                var descriptor = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
                let polled = poll(&descriptor, 1, remainingMs)
                if polled <= 0 {
                    return (false, polled == 0 ? ETIMEDOUT : errno)
                }
                continue
            }
            return (false, err)
        }
        return (true, 0)
    }
}

private enum RecvOutcome {
    case data(Data)
    case eof(partial: Data)
    case timeout(partial: Data)
    case error(Int32, partial: Data)
}

private func recvResponse(
    _ fd: Int32,
    mode: ResponseMode,
    expectContains: String?,
    timeoutMs: Int32
) -> RecvOutcome {
    let deadline = ProcessInfo.processInfo.systemUptime + Double(max(1, timeoutMs)) / 1000.0
    let maxBytes = 65_536
    var collected = Data()
    var chunk = [UInt8](repeating: 0, count: 2048)
    let expectBytes = expectContains.map { Data($0.utf8) }

    while true {
        let now = ProcessInfo.processInfo.systemUptime
        if now >= deadline {
            return .timeout(partial: collected)
        }
        let remainingMs = Int32(max(1, Int((deadline - now) * 1000.0)))
        var descriptor = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
        let polled = poll(&descriptor, 1, remainingMs)
        if polled == 0 {
            return .timeout(partial: collected)
        }
        if polled < 0 {
            if errno == EINTR { continue }
            return .error(errno, partial: collected)
        }

        let count = recv(fd, &chunk, chunk.count, 0)
        if count > 0 {
            collected.append(contentsOf: chunk[0 ..< count])
            switch mode {
            case .lockdownFramed:
                if collected.count >= 4 {
                    let bodyLength = collected.withUnsafeBytes { raw -> Int in
                        let be = raw.loadUnaligned(as: UInt32.self)
                        return Int(UInt32(bigEndian: be))
                    }
                    let targetLength = min(maxBytes, 4 + max(0, bodyLength))
                    if collected.count >= targetLength {
                        return .data(collected)
                    }
                }
            case .rawEcho:
                if let expectBytes {
                    if collected.range(of: expectBytes) != nil {
                        return .data(collected)
                    }
                } else {
                    return .data(collected)
                }
            case .connectOnly:
                return .data(collected)
            }
            if collected.count >= maxBytes {
                return .data(collected)
            }
        } else if count == 0 {
            return collected.isEmpty ? .eof(partial: collected) : .data(collected)
        } else {
            let err = errno
            if err == EINTR { continue }
            if err == EAGAIN || err == EWOULDBLOCK { continue }
            return .error(err, partial: collected)
        }
    }
}

@discardableResult
func attempt(
    _ label: String,
    destination: String,
    port: UInt16,
    kind: SocketKind,
    sourceBind: String? = nil,
    sourceV6: String? = nil,
    sourceScopeID: UInt32 = 0,
    bindLo0: Bool = false,
    scopeID: UInt32 = 0,
    payload: Data = Data(),
    mode: ResponseMode = .rawEcho,
    expectContains: String? = nil,
    connectTimeoutMs: Int32 = 500,
    readTimeoutMs: Int32 = 700
) -> Bool {
    let log = ProbeLog.shared.log
    let family = kind == .ipv4 ? AF_INET : AF_INET6
    let fd = socket(family, SOCK_STREAM, 0)
    guard fd >= 0 else {
        log("TEST \(label) | socket errno=\(errno)")
        return false
    }
    defer { close(fd) }

    var noSigPipe: Int32 = 1
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))

    if family == AF_INET6 {
        var v6only: Int32 = kind == .ipv6 ? 1 : 0
        setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, socklen_t(MemoryLayout<Int32>.size))
    }

    if bindLo0 {
        var index = if_nametoindex("lo0")
        if index != 0 {
            if family == AF_INET6 {
                setsockopt(fd, IPPROTO_IPV6, IPV6_BOUND_IF, &index, socklen_t(MemoryLayout<UInt32>.size))
            } else {
                setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &index, socklen_t(MemoryLayout<UInt32>.size))
            }
        }
    }

    if let sourceV6 {
        var source = sockaddr_in6()
        source.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
        source.sin6_family = sa_family_t(AF_INET6)
        source.sin6_scope_id = sourceScopeID
        guard sourceV6.withCString({ inet_pton(AF_INET6, $0, &source.sin6_addr) }) == 1 else {
            log("TEST \(label) | bad sourceV6")
            return false
        }
        let rc = withUnsafePointer(to: &source) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in6>.size))
            }
        }
        if rc != 0 {
            log("TEST \(label) | srcbind errno=\(errno)")
            return false
        }
    } else if let sourceBind {
        if kind == .ipv4 {
            var source = sockaddr_in()
            source.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            source.sin_family = sa_family_t(AF_INET)
            guard sourceBind.withCString({ inet_pton(AF_INET, $0, &source.sin_addr) }) == 1 else {
                log("TEST \(label) | bad sourceBind")
                return false
            }
            let rc = withUnsafePointer(to: &source) { pointer in
                pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
            if rc != 0 {
                log("TEST \(label) | srcbind errno=\(errno)")
                return false
            }
        } else {
            var source = sockaddr_in6()
            source.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
            source.sin6_family = sa_family_t(AF_INET6)
            let mapped = "::ffff:\(sourceBind)"
            guard mapped.withCString({ inet_pton(AF_INET6, $0, &source.sin6_addr) }) == 1 else {
                log("TEST \(label) | bad mapped sourceBind")
                return false
            }
            let rc = withUnsafePointer(to: &source) { pointer in
                pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in6>.size))
                }
            }
            if rc != 0 {
                log("TEST \(label) | srcbind errno=\(errno)")
                return false
            }
        }
    }

    let flags = fcntl(fd, F_GETFL, 0)
    _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)

    var connectResult: Int32 = 0
    if kind == .ipv4 {
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = port.bigEndian
        guard destination.withCString({ inet_pton(AF_INET, $0, &address.sin_addr) }) == 1 else {
            log("TEST \(label) | bad destination")
            return false
        }
        connectResult = withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
    } else {
        var address = sockaddr_in6()
        address.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
        address.sin6_family = sa_family_t(AF_INET6)
        address.sin6_port = port.bigEndian
        address.sin6_scope_id = scopeID
        guard destination.withCString({ inet_pton(AF_INET6, $0, &address.sin6_addr) }) == 1 else {
            log("TEST \(label) | bad destination")
            return false
        }
        connectResult = withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in6>.size))
            }
        }
    }

    if connectResult != 0 {
        let error = errno
        if error != EINPROGRESS && error != EWOULDBLOCK {
            log("TEST \(label) | connect errno=\(error)")
            return false
        }
        var descriptor = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
        let polled = poll(&descriptor, 1, connectTimeoutMs)
        if polled <= 0 {
            log("TEST \(label) | connect timeout")
            return false
        }
        var socketError: Int32 = 0
        var length = socklen_t(MemoryLayout<Int32>.size)
        _ = getsockopt(fd, SOL_SOCKET, SO_ERROR, &socketError, &length)
        if socketError != 0 {
            log("TEST \(label) | connect SO_ERROR=\(socketError)")
            return false
        }
    }

    let localName = socketAddressName(fd, peer: false)
    let peerName = socketAddressName(fd, peer: true)

    if mode == .connectOnly {
        log("TEST \(label) | connected local=\(localName) peer=\(peerName)")
        return true
    }

    if !payload.isEmpty {
        let sendResult = sendAll(fd, data: payload, timeoutMs: readTimeoutMs)
        if !sendResult.ok {
            log("TEST \(label) | connected local=\(localName) peer=\(peerName) send errno=\(sendResult.err)")
            return false
        }
    }

    switch recvResponse(fd, mode: mode, expectContains: expectContains, timeoutMs: readTimeoutMs) {
    case let .data(data):
        let matched: Bool
        if let expectContains {
            matched = data.range(of: Data(expectContains.utf8)) != nil
        } else {
            matched = true
        }
        let bodyData = (mode == .lockdownFramed && data.count > 4) ? data.dropFirst(4) : data[...]
        let preview = (String(data: bodyData, encoding: .utf8) ?? "")
            .replacingOccurrences(of: "\n", with: " ")
            .replacingOccurrences(of: "\t", with: " ")
            .prefix(120)
        log("TEST \(label) | connected local=\(localName) peer=\(peerName) recv=\(data.count) expect=\(matched) text=\(preview)")
        return matched
    case let .eof(partial):
        log("TEST \(label) | connected local=\(localName) peer=\(peerName) recv=0 partial=\(partial.count) (peer closed)")
        return false
    case let .timeout(partial):
        log("TEST \(label) | connected local=\(localName) peer=\(peerName) recv=timeout partial=\(partial.count)")
        return false
    case let .error(err, partial):
        log("TEST \(label) | connected local=\(localName) peer=\(peerName) recv=-1 errno=\(err) partial=\(partial.count)")
        return false
    }
}

func queryTypeFrame() -> Data {
    let xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
        + "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" "
        + "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">"
        + "<plist version=\"1.0\"><dict><key>Request</key><string>QueryType</string></dict></plist>"
    let body = Data(xml.utf8)
    var length = UInt32(body.count).bigEndian
    var frame = Data(bytes: &length, count: 4)
    frame.append(body)
    return frame
}

/// Checks whether a sandboxed app can resolve and open a `utun` kernel control
/// socket (`PF_SYSTEM = 32`, `SYSPROTO_CONTROL = 2`,
/// `CTLIOCGINFO = _IOWR('N', 3, struct ctl_info) = 0xc0644e03`).
func probeUTunControl() -> String {
    let fd = socket(32, SOCK_DGRAM, 2)
    guard fd >= 0 else { return "PF_SYSTEM socket errno=\(errno)" }
    defer { close(fd) }

    // struct ctl_info { uint32_t ctl_id; char ctl_name[96]; }
    let info = UnsafeMutableRawPointer.allocate(byteCount: 100, alignment: 4)
    defer { info.deallocate() }
    memset(info, 0, 100)
    _ = "com.apple.net.utun_control".withCString { name in
        strlcpy(info.advanced(by: 4).assumingMemoryBound(to: CChar.self), name, 96)
    }
    guard ioctl(fd, UInt(0xc0644e03), info) == 0 else {
        return "CTLIOCGINFO errno=\(errno)"
    }
    let controlID = info.load(fromByteOffset: 0, as: UInt32.self)

    // struct sockaddr_ctl (32 bytes on Darwin)
    var control = [UInt8](repeating: 0, count: 32)
    control[0] = 32
    control[1] = 32 // AF_SYSTEM
    control[2] = 2  // AF_SYS_CONTROL
    control[3] = 0
    control[4] = UInt8(controlID & 0xff)
    control[5] = UInt8((controlID >> 8) & 0xff)
    control[6] = UInt8((controlID >> 16) & 0xff)
    control[7] = UInt8((controlID >> 24) & 0xff)

    let rc = control.withUnsafeBytes { raw -> Int32 in
        guard let base = raw.baseAddress else { return -1 }
        return base.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            connect(fd, $0, socklen_t(control.count))
        }
    }
    if rc != 0 {
        return "socket OK, ctl_id=\(controlID), utun connect errno=\(errno)"
    }
    return "socket OK, ctl_id=\(controlID), utun connect succeeded"
}

// MARK: - Probe sequence

func runProbes() {
    guard ProbeLog.shared.beginRunIfIdle() else { return }
    defer { ProbeLog.shared.finishRun() }

    let log = ProbeLog.shared.log
    log("== LDProbe ==")
    log("time=\(Int(Date().timeIntervalSince1970)) ios=\(UIDevice.current.systemVersion)")

    let all = readInterfaces()
    log("--- interfaces ---")
    let interestingV6: Set<String> = ["lo0", "en0", "bridge100", "awdl0", "llw0", "nan0"]
    for item in all {
        if item.family == AF_INET {
            log("IF4 \(item.name) [\(item.roleTag)] \(item.ip) mask=\(item.netmask ?? "-") flags=\(flagDescription(item.flags))")
        } else if item.family == AF_INET6 && (interestingV6.contains(item.name) || item.isCellular || item.isHotspotBridge) {
            log("IF6 \(item.name) [\(item.roleTag)] \(item.ip) scope=\(item.scopeID) flags=\(flagDescription(item.flags))")
        }
    }

    let nonLoopbackV4 = all.filter { $0.family == AF_INET && !$0.isLoopback && !$0.ip.hasPrefix("127.") }
    let nonP2P = nonLoopbackV4
        .filter { !$0.isPointToPoint && !$0.isTunnel && !$0.isCellular }
        .sorted { ($0.isUp ? 0 : 1, $0.name) < ($1.isUp ? 0 : 1, $1.name) }
    let cellularP2P = nonLoopbackV4.filter { $0.isCellular }
    let tunnels = nonLoopbackV4.filter { $0.isTunnel }
    log("non-P2P IPv4 candidates: \(nonP2P.map { "\($0.name)[\($0.roleTag)]=\($0.ip)" }.joined(separator: ", "))")
    log("cellular P2P IPv4 candidates: \(cellularP2P.map { "\($0.name)=\($0.ip)" }.joined(separator: ", "))")
    log("tunnel IPv4 interfaces (out of no-VPN scope): \(tunnels.map { "\($0.name)=\($0.ip)" }.joined(separator: ", "))")

    let ping = Data("PING".utf8)
    log("--- IPv4 self-listener tests (ephemeral port != 62078) ---")
    let listener4 = EchoListener(family: AF_INET)
    let echoPort = listener4.port
    if echoPort != 0 {
        attempt("echo v4 127.0.0.1 <- no src", destination: "127.0.0.1", port: echoPort, kind: .ipv4, payload: ping, expectContains: "PONG")
        attempt("echo v4 127.0.0.2 <- no src (alt loopback)", destination: "127.0.0.2", port: echoPort, kind: .ipv4, payload: ping, expectContains: "PONG", connectTimeoutMs: 350)
        for item in nonP2P.prefix(3) {
            attempt("echo v4 127.0.0.1 <- src \(item.name)", destination: "127.0.0.1", port: echoPort, kind: .ipv4, sourceBind: item.ip, payload: ping, expectContains: "PONG")
            attempt("echo v4 \(item.name)IP <- no src", destination: item.ip, port: echoPort, kind: .ipv4, payload: ping, expectContains: "PONG")
            attempt("echo v4 0.0.0.0 <- src \(item.name)", destination: "0.0.0.0", port: echoPort, kind: .ipv4, sourceBind: item.ip, payload: ping, expectContains: "PONG")
            attempt("echo map 0.0.0.0 <- src \(item.name) lo0", destination: "::ffff:0.0.0.0", port: echoPort, kind: .ipv6Mapped, sourceBind: item.ip, bindLo0: true, payload: ping, expectContains: "PONG")
        }
        for item in cellularP2P.prefix(2) {
            attempt("echo v4 127.0.0.1 <- src \(item.name)", destination: "127.0.0.1", port: echoPort, kind: .ipv4, sourceBind: item.ip, payload: ping, expectContains: "PONG")
            attempt("echo v4 \(item.name)IP <- no src", destination: item.ip, port: echoPort, kind: .ipv4, payload: ping, expectContains: "PONG")
            attempt("echo v4 \(item.name)IP <- src \(item.name)", destination: item.ip, port: echoPort, kind: .ipv4, sourceBind: item.ip, payload: ping, expectContains: "PONG")
            attempt("echo v4 0.0.0.0 <- src \(item.name)", destination: "0.0.0.0", port: echoPort, kind: .ipv4, sourceBind: item.ip, payload: ping, expectContains: "PONG")
            attempt("echo map 0.0.0.0 <- src \(item.name) lo0", destination: "::ffff:0.0.0.0", port: echoPort, kind: .ipv6Mapped, sourceBind: item.ip, bindLo0: true, payload: ping, expectContains: "PONG")
        }
    }
    listener4.stop()

    log("--- lockdownd port 62078 tests ---")
    let frame = queryTypeFrame()
    let expectLockdown = "com.apple.mobile.lockdown"
    var directReachable = false
    var wifiDirect = false
    var hotspotBridgeDirect = false
    var otherDirect = false
    for item in nonP2P.prefix(3) {
        let hitTarget = attempt(
            "LD map \(item.name)IP <- no src lo0",
            destination: "::ffff:\(item.ip)",
            port: 62078,
            kind: .ipv6Mapped,
            bindLo0: true,
            payload: frame,
            mode: .lockdownFramed,
            expectContains: expectLockdown,
            connectTimeoutMs: 600,
            readTimeoutMs: 900
        )
        let hitZero = attempt(
            "LD map 0.0.0.0 <- src \(item.name) lo0",
            destination: "::ffff:0.0.0.0",
            port: 62078,
            kind: .ipv6Mapped,
            sourceBind: item.ip,
            bindLo0: true,
            payload: frame,
            mode: .lockdownFramed,
            expectContains: expectLockdown,
            connectTimeoutMs: 600,
            readTimeoutMs: 900
        )
        if hitTarget || hitZero {
            directReachable = true
            if item.name == "en0" { wifiDirect = true }
            else if item.isHotspotBridge { hotspotBridgeDirect = true }
            else { otherDirect = true }
        }
    }

    attempt(
        "LD map 0.0.0.0 <- no src lo0 (loopback source)",
        destination: "::ffff:0.0.0.0",
        port: 62078,
        kind: .ipv6Mapped,
        bindLo0: true,
        payload: frame,
        mode: .lockdownFramed,
        expectContains: expectLockdown,
        connectTimeoutMs: 600,
        readTimeoutMs: 700
    )

    for item in cellularP2P.prefix(2) {
        attempt("LD map \(item.name)IP <- no src lo0", destination: "::ffff:\(item.ip)", port: 62078, kind: .ipv6Mapped, bindLo0: true, payload: frame, mode: .lockdownFramed, expectContains: expectLockdown, connectTimeoutMs: 600, readTimeoutMs: 700)
        attempt("LD map \(item.name)IP <- src \(item.name) lo0", destination: "::ffff:\(item.ip)", port: 62078, kind: .ipv6Mapped, sourceBind: item.ip, bindLo0: true, payload: frame, mode: .lockdownFramed, expectContains: expectLockdown, connectTimeoutMs: 600, readTimeoutMs: 700)
        attempt("LD map 0.0.0.0 <- src \(item.name) lo0", destination: "::ffff:0.0.0.0", port: 62078, kind: .ipv6Mapped, sourceBind: item.ip, bindLo0: true, payload: frame, mode: .lockdownFramed, expectContains: expectLockdown, connectTimeoutMs: 600, readTimeoutMs: 700)
    }

    log("--- sandbox port 62078 negative controls ---")
    attempt("LD v4 127.0.0.1 <- no src (sandbox)", destination: "127.0.0.1", port: 62078, kind: .ipv4, payload: frame, mode: .lockdownFramed, expectContains: expectLockdown, connectTimeoutMs: 500, readTimeoutMs: 500)
    attempt("LD v4 0.0.0.0 <- no src (sandbox)", destination: "0.0.0.0", port: 62078, kind: .ipv4, payload: frame, mode: .lockdownFramed, expectContains: expectLockdown, connectTimeoutMs: 500, readTimeoutMs: 500)
    if let firstNonP2P = nonP2P.first {
        attempt("LD v4 \(firstNonP2P.name)IP <- no src (sandbox)", destination: firstNonP2P.ip, port: 62078, kind: .ipv4, payload: frame, mode: .lockdownFramed, expectContains: expectLockdown, connectTimeoutMs: 500, readTimeoutMs: 500)
    }
    if let firstPdp = cellularP2P.first {
        attempt("LD v4 \(firstPdp.name)IP <- no src (sandbox)", destination: firstPdp.ip, port: 62078, kind: .ipv4, payload: frame, mode: .lockdownFramed, expectContains: expectLockdown, connectTimeoutMs: 500, readTimeoutMs: 500)
    }
    attempt("LD map 127.0.0.1 <- no src (sandbox)", destination: "::ffff:127.0.0.1", port: 62078, kind: .ipv6Mapped, payload: frame, mode: .lockdownFramed, expectContains: expectLockdown, connectTimeoutMs: 500, readTimeoutMs: 500)
    attempt("LD v6 ::1 <- no src (sandbox)", destination: "::1", port: 62078, kind: .ipv6, payload: frame, mode: .lockdownFramed, expectContains: expectLockdown, connectTimeoutMs: 500, readTimeoutMs: 500)
    attempt("LD v6 :: <- no src (sandbox)", destination: "::", port: 62078, kind: .ipv6, payload: frame, mode: .lockdownFramed, expectContains: expectLockdown, connectTimeoutMs: 500, readTimeoutMs: 500)

    log("--- IPv6 diagnostics ---")
    let listener6 = EchoListener(family: AF_INET6)
    let echoPort6 = listener6.port
    if echoPort6 != 0 {
        attempt("echo6 ::1 <- no src", destination: "::1", port: echoPort6, kind: .ipv6, payload: ping, expectContains: "PONG")
        attempt("echo6 :: <- no src", destination: "::", port: echoPort6, kind: .ipv6, payload: ping, expectContains: "PONG")
        if let en0V6 = all.first(where: { $0.family == AF_INET6 && $0.name == "en0" }) {
            attempt("echo6 en0 <- no src", destination: en0V6.ip, port: echoPort6, kind: .ipv6, scopeID: en0V6.scopeID, payload: ping, expectContains: "PONG")
        }
        for item in all.filter({ $0.family == AF_INET6 && $0.isCellular }).prefix(2) {
            attempt("echo6 \(item.name) <- no src", destination: item.ip, port: echoPort6, kind: .ipv6, scopeID: item.scopeID, payload: ping, expectContains: "PONG")
        }
        if let llw = all.first(where: { $0.family == AF_INET6 && $0.name == "llw0" && $0.ip.lowercased().hasPrefix("fe80:") }) {
            let llwScope = llw.scopeID != 0 ? llw.scopeID : if_nametoindex("llw0")
            attempt("echo6 :: <- src llw0", destination: "::", port: echoPort6, kind: .ipv6, sourceV6: llw.ip, sourceScopeID: llwScope, payload: ping, expectContains: "PONG")
            attempt("echo6 llw0IP <- no src", destination: llw.ip, port: echoPort6, kind: .ipv6, scopeID: llwScope, payload: ping, expectContains: "PONG")
            attempt("LD v6 llw0IP <- no src (sandbox)", destination: llw.ip, port: 62078, kind: .ipv6, scopeID: llwScope, payload: frame, mode: .lockdownFramed, expectContains: expectLockdown, connectTimeoutMs: 500, readTimeoutMs: 500)
            attempt("LD v6 :: <- src llw0 (sandbox)", destination: "::", port: 62078, kind: .ipv6, sourceV6: llw.ip, sourceScopeID: llwScope, payload: frame, mode: .lockdownFramed, expectContains: expectLockdown, connectTimeoutMs: 500, readTimeoutMs: 500)
            attempt("LD map 0.0.0.0 <- srcV6 llw0 (cross-family)", destination: "::ffff:0.0.0.0", port: 62078, kind: .ipv6Mapped, sourceV6: llw.ip, sourceScopeID: llwScope, payload: frame, mode: .lockdownFramed, expectContains: expectLockdown, connectTimeoutMs: 500, readTimeoutMs: 500)
        }
    }
    listener6.stop()

    log("--- local RSD / remotepairingdeviced port checks ---")
    attempt("RSD v4 127.0.0.1:49152", destination: "127.0.0.1", port: 49152, kind: .ipv4, mode: .connectOnly, connectTimeoutMs: 400)
    attempt("RSD v4 127.0.0.1:49153", destination: "127.0.0.1", port: 49153, kind: .ipv4, mode: .connectOnly, connectTimeoutMs: 400)
    if let firstNonP2P = nonP2P.first {
        attempt("RSD v4 \(firstNonP2P.name)IP:49152", destination: firstNonP2P.ip, port: 49152, kind: .ipv4, mode: .connectOnly, connectTimeoutMs: 400)
    }

    log("--- capability diagnostics ---")
    let raw4 = socket(AF_INET, SOCK_RAW, IPPROTO_TCP)
    log("CAP raw AF_INET socket: \(raw4 >= 0 ? "created" : "errno=\(errno)")")
    if raw4 >= 0 { close(raw4) }
    let raw6 = socket(AF_INET6, SOCK_RAW, IPPROTO_TCP)
    log("CAP raw AF_INET6 socket: \(raw6 >= 0 ? "created" : "errno=\(errno)")")
    if raw6 >= 0 { close(raw6) }
    let route = socket(AF_ROUTE, SOCK_RAW, 0)
    log("CAP AF_ROUTE socket: \(route >= 0 ? "created (route writes not attempted)" : "errno=\(errno)")")
    if route >= 0 { close(route) }
    log("CAP PF_SYSTEM/utun: \(probeUTunControl())")

    log(
        "SUMMARY directReachable=\(directReachable) wifiDirect=\(wifiDirect) hotspotBridgeDirect=\(hotspotBridgeDirect) "
            + "otherDirect=\(otherDirect) nonP2P=\(nonP2P.count) cellularP2P=\(cellularP2P.count) tunnels=\(tunnels.count)"
    )
    log("=== DONE ===")
}

// MARK: - UIKit shell

final class ProbeViewController: UIViewController {
    private lazy var rerunButton = UIBarButtonItem(
        title: "Re-run",
        style: .plain,
        target: self,
        action: #selector(handleRerun)
    )
    private lazy var copyButton = UIBarButtonItem(
        title: "Copy",
        style: .plain,
        target: self,
        action: #selector(handleCopy)
    )
    private lazy var shareButton = UIBarButtonItem(
        barButtonSystemItem: .action,
        target: self,
        action: #selector(handleShare)
    )

    override func viewDidLoad() {
        super.viewDidLoad()
        title = "Lockdown Probe"
        view.backgroundColor = .systemBackground
        navigationItem.leftBarButtonItem = rerunButton
        navigationItem.rightBarButtonItems = [shareButton, copyButton]

        let textView = UITextView()
        textView.translatesAutoresizingMaskIntoConstraints = false
        textView.isEditable = false
        textView.isSelectable = true
        textView.font = UIFont.monospacedSystemFont(ofSize: 11, weight: .regular)
        textView.textContainerInset = UIEdgeInsets(top: 12, left: 8, bottom: 12, right: 8)
        view.addSubview(textView)
        NSLayoutConstraint.activate([
            textView.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            textView.trailingAnchor.constraint(equalTo: view.trailingAnchor),
            textView.topAnchor.constraint(equalTo: view.safeAreaLayoutGuide.topAnchor),
            textView.bottomAnchor.constraint(equalTo: view.bottomAnchor)
        ])

        ProbeLog.shared.textView = textView
        ProbeLog.shared.onRunningStateChanged = { [weak self] isRunning in
            self?.rerunButton.isEnabled = !isRunning
            self?.title = isRunning ? "Probing…" : "Lockdown Probe"
        }
        rerunButton.isEnabled = !ProbeLog.shared.isRunning
        textView.text = ProbeLog.shared.snapshot()
    }

    @objc private func handleRerun() {
        DispatchQueue.global(qos: .userInitiated).async {
            runProbes()
        }
    }

    @objc private func handleCopy() {
        UIPasteboard.general.string = ProbeLog.shared.snapshot()
        copyButton.title = "Copied"
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.2) { [weak self] in
            self?.copyButton.title = "Copy"
        }
    }

    @objc private func handleShare() {
        var items: [Any] = []
        if let fileURL = ProbeLog.shared.fileURL,
           FileManager.default.fileExists(atPath: fileURL.path) {
            items.append(fileURL)
        } else {
            items.append(ProbeLog.shared.snapshot())
        }
        let sheet = UIActivityViewController(activityItems: items, applicationActivities: nil)
        sheet.popoverPresentationController?.barButtonItem = shareButton
        present(sheet, animated: true)
    }
}

final class SceneDelegate: UIResponder, UIWindowSceneDelegate {
    var window: UIWindow?

    func scene(
        _ scene: UIScene,
        willConnectTo session: UISceneSession,
        options connectionOptions: UIScene.ConnectionOptions
    ) {
        guard let windowScene = scene as? UIWindowScene else { return }
        let window = UIWindow(windowScene: windowScene)
        window.rootViewController = UINavigationController(rootViewController: ProbeViewController())
        window.makeKeyAndVisible()
        self.window = window
    }
}

@main
final class AppDelegate: UIResponder, UIApplicationDelegate {
    func application(
        _ application: UIApplication,
        didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]? = nil
    ) -> Bool {
        DispatchQueue.global(qos: .userInitiated).asyncAfter(deadline: .now() + 0.3) {
            runProbes()
        }
        return true
    }
}
