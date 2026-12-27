import Darwin
import Foundation

// MARK: - logging

enum LogLevel: Int { case debug = 0, info, warn }

final class Log {
    static var level: LogLevel = .info
    static var path: String?
    private static let lock = NSLock()
    private static var handle: FileHandle?
    private static let fmt: DateFormatter = {
        let f = DateFormatter()
        f.dateFormat = "MM-dd HH:mm:ss"
        return f
    }()

    static func write(_ lvl: LogLevel, _ msg: String) {
        guard lvl.rawValue >= level.rawValue else { return }
        let tag = lvl == .debug ? "D" : lvl == .info ? "I" : "W"
        let line = "\(fmt.string(from: Date())) \(tag) \(msg)\n"
        lock.lock(); defer { lock.unlock() }
        guard let path = path else {
            FileHandle.standardError.write(line.data(using: .utf8)!)
            return
        }
        if handle == nil {
            if !FileManager.default.fileExists(atPath: path) {
                FileManager.default.createFile(atPath: path, contents: nil)
            }
            handle = FileHandle(forWritingAtPath: path)
            handle?.seekToEndOfFile()
        }
        handle?.write(line.data(using: .utf8)!)
        if let h = handle, h.offsetInFile > 2 << 20 {  // rotate at 2 MB
            h.closeFile(); handle = nil
            try? FileManager.default.removeItem(atPath: path + ".1")
            try? FileManager.default.moveItem(atPath: path, toPath: path + ".1")
        }
    }
    static func d(_ m: @autoclosure () -> String) { if level == .debug { write(.debug, m()) } }
    static func i(_ m: String) { write(.info, m) }
    static func w(_ m: String) { write(.warn, m) }
}

// MARK: - helper programs

/// Run a program and collect what it prints. Everything Foundation creates for the call is released before
/// this returns. Process and Pipe hand out autoreleased objects, and on the service's threads that never end
/// (the capture poller, the PAC re-check) nothing else would ever release them: each call then left one or
/// two descriptors open for good. After some 10 000 of them (a few days of uptime) new pipes get numbers
/// beyond OPEN_MAX and posix_spawn refuses to start anything — "Bad file descriptor" — so pf rules could no
/// longer be loaded, while ordinary connections went on working.
@discardableResult
func runTool(_ path: String, _ args: [String], input: String? = nil, mergeErrors: Bool = true) -> (code: Int32, out: String) {
    autoreleasepool {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: path)
        p.arguments = args
        let out = Pipe()
        p.standardOutput = out
        if mergeErrors { p.standardError = out } else { p.standardError = FileHandle.nullDevice }
        let inp: Pipe? = input == nil ? nil : Pipe()
        if let i = inp { p.standardInput = i } else { p.standardInput = FileHandle.nullDevice }
        do { try p.run() } catch { return (-1, "\(error)") }
        if let s = input, let i = inp {
            i.fileHandleForWriting.write(s.data(using: .utf8)!)
            i.fileHandleForWriting.closeFile()
        }
        let d = out.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        return (p.terminationStatus, String(decoding: d, as: UTF8.self))
    }
}

/// How many descriptors (sockets, pipes, files) this process holds open right now.
func openDescriptors() -> Int {
    let pid = getpid()
    let size = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, nil, 0)
    guard size > 0 else { return -1 }
    var fds = [proc_fdinfo](repeating: proc_fdinfo(), count: Int(size) / MemoryLayout<proc_fdinfo>.size + 16)
    let got = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, &fds, Int32(fds.count * MemoryLayout<proc_fdinfo>.size))
    return got > 0 ? Int(got) / MemoryLayout<proc_fdinfo>.size : -1
}

// MARK: - errors

struct NetError: Error, CustomStringConvertible {
    let description: String
    static func sys(_ what: String, _ e: Int32 = errno) -> NetError {
        NetError(description: "\(what): \(String(cString: strerror(e)))")
    }
    static let timeout = NetError(description: "timed out")
    static let eof = NetError(description: "eof")
}

// MARK: - sockets

func isIPv4(_ s: String) -> Bool {
    var a = in_addr()
    return inet_pton(AF_INET, s, &a) == 1
}

func sockaddrIn(_ ip: String, _ port: UInt16) -> sockaddr_in? {
    var a = sockaddr_in()
    a.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    a.sin_family = sa_family_t(AF_INET)
    a.sin_port = port.bigEndian
    guard inet_pton(AF_INET, ip, &a.sin_addr) == 1 else { return nil }
    return a
}

func setOpt(_ fd: Int32, _ level: Int32, _ name: Int32, _ value: Int32) {
    var v = value
    setsockopt(fd, level, name, &v, socklen_t(MemoryLayout<Int32>.size))
}

func tcpConnect(_ ip: String, _ port: UInt16, timeout: Double) throws -> Int32 {
    guard var addr = sockaddrIn(ip, port) else { throw NetError(description: "bad ip \(ip)") }
    let fd = socket(AF_INET, SOCK_STREAM, 0)
    if fd < 0 { throw NetError.sys("socket") }
    setOpt(fd, SOL_SOCKET, SO_NOSIGPIPE, 1)
    let flags = fcntl(fd, F_GETFL, 0)
    _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)
    let r = withUnsafePointer(to: &addr) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
        }
    }
    if r != 0 {
        if errno != EINPROGRESS { let e = errno; close(fd); throw NetError.sys("connect", e) }
        var p = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
        let pr = poll(&p, 1, Int32(timeout * 1000))
        if pr <= 0 { close(fd); throw NetError.timeout }
        var err: Int32 = 0
        var len = socklen_t(MemoryLayout<Int32>.size)
        getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len)
        if err != 0 { close(fd); throw NetError.sys("connect", err) }
    }
    _ = fcntl(fd, F_SETFL, flags & ~O_NONBLOCK)
    setOpt(fd, IPPROTO_TCP, TCP_NODELAY, 1)
    return fd
}

func sendAll(_ fd: Int32, _ data: [UInt8]) throws {
    var off = 0
    while off < data.count {
        let n = data.withUnsafeBytes { send(fd, $0.baseAddress! + off, data.count - off, 0) }
        if n < 0 {
            if errno == EINTR { continue }
            throw NetError.sys("send")
        }
        off += n
    }
}

func sendAll(_ fd: Int32, _ data: ArraySlice<UInt8>) throws { try sendAll(fd, Array(data)) }

/// recv with timeout (seconds, nil = block). Returns [] on EOF, throws on timeout/error.
func recvSome(_ fd: Int32, max: Int = 65536, timeout: Double?) throws -> [UInt8] {
    if let t = timeout {
        var p = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
        while true {
            let r = poll(&p, 1, Int32(t * 1000))
            if r < 0 && errno == EINTR { continue }
            if r == 0 { throw NetError.timeout }
            if r < 0 { throw NetError.sys("poll") }
            break
        }
    }
    var buf = [UInt8](repeating: 0, count: max)
    while true {
        let n = buf.withUnsafeMutableBytes { recv(fd, $0.baseAddress!, max, 0) }
        if n < 0 {
            if errno == EINTR { continue }
            throw NetError.sys("recv")
        }
        return Array(buf[0..<n])
    }
}

func recvExact(_ fd: Int32, _ n: Int, timeout: Double) throws -> [UInt8] {
    var out = [UInt8]()
    while out.count < n {
        let d = try recvSome(fd, max: n - out.count, timeout: timeout)
        if d.isEmpty { throw NetError.eof }
        out += d
    }
    return out
}

func localAddress(_ fd: Int32) -> (String, UInt16)? {
    var a = sockaddr_in()
    var len = socklen_t(MemoryLayout<sockaddr_in>.size)
    let r = withUnsafeMutablePointer(to: &a) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &len) }
    }
    guard r == 0 else { return nil }
    var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
    inet_ntop(AF_INET, &a.sin_addr, &buf, socklen_t(buf.count))
    return (String(cString: buf), UInt16(bigEndian: a.sin_port))
}

func peerAddress(_ fd: Int32) -> (String, UInt16)? {
    var a = sockaddr_in()
    var len = socklen_t(MemoryLayout<sockaddr_in>.size)
    let r = withUnsafeMutablePointer(to: &a) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getpeername(fd, $0, &len) }
    }
    guard r == 0 else { return nil }
    var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
    inet_ntop(AF_INET, &a.sin_addr, &buf, socklen_t(buf.count))
    return (String(cString: buf), UInt16(bigEndian: a.sin_port))
}

/// Follows the framing of a TLS stream to tell whether it has stopped in the middle of a record.
struct TLSRecordTracker {
    private var header = [UInt8]()
    private var need = 0             // bytes of the current record still to come
    private(set) var valid = true    // false once the stream turned out not to be TLS
    var midRecord: Bool { valid && (need > 0 || !header.isEmpty) }

    mutating func feed(_ p: UnsafeRawPointer, _ n: Int) {
        guard valid else { return }
        var i = 0
        while i < n {
            if need > 0 {
                let k = min(need, n - i)
                need -= k; i += k
                continue
            }
            header.append(p.load(fromByteOffset: i, as: UInt8.self)); i += 1
            if header.count == 5 {
                let len = Int(header[3]) << 8 | Int(header[4])
                if !(20...24).contains(header[0]) || header[1] != 3 || len > 18432 { valid = false; return }
                need = len
                header.removeAll(keepingCapacity: true)
            }
        }
    }
}

enum HelloReply { case answered, silent, clientGone, clientData }

/// After the client's first payload went upstream: did the server say anything within `timeout`?
/// Nothing is consumed from either socket.
func waitReply(up: Int32, client: Int32, timeout: Double) -> HelloReply {
    let deadline = Date().addingTimeInterval(timeout)
    var fds = [pollfd(fd: up, events: Int16(POLLIN), revents: 0),
               pollfd(fd: client, events: Int16(POLLIN), revents: 0)]
    while true {
        let left = deadline.timeIntervalSinceNow
        if left <= 0 { return .silent }
        fds[0].revents = 0; fds[1].revents = 0
        let r = poll(&fds, 2, Int32(left * 1000) + 1)
        if r < 0 { if errno == EINTR { continue }; return .answered }
        if r == 0 { return .silent }
        if fds[0].revents != 0 { return .answered }          // data, a reset or a close: relay sorts it out
        if fds[1].revents != 0 {
            var b: UInt8 = 0
            return recv(client, &b, 1, MSG_PEEK) > 0 ? .clientData : .clientGone
        }
    }
}

/// Is there something to read (as opposed to a close or a reset)? Nothing is consumed.
func hasData(_ fd: Int32) -> Bool {
    var b: UInt8 = 0
    return recv(fd, &b, 1, MSG_PEEK | MSG_DONTWAIT) > 0
}

/// Keep a connection open without answering it until the other side gives up (or `max` seconds pass).
func waitClose(_ fd: Int32, max: Double) {
    let deadline = Date().addingTimeInterval(max)
    var buf = [UInt8](repeating: 0, count: 4096)
    while true {
        let left = deadline.timeIntervalSinceNow
        if left <= 0 { return }
        var p = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
        let r = poll(&p, 1, Int32(left * 1000) + 1)
        if r < 0 { if errno == EINTR { continue }; return }
        if r == 0 { return }
        let n = buf.withUnsafeMutableBytes { recv(fd, $0.baseAddress!, 4096, 0) }
        if n <= 0 { return }
    }
}

/// Shuffle bytes between two sockets until both sides close. Returns (client->up, up->client, error).
/// With `watch` (a TLS connection sent as is), two ways the DPI kills connections are reported instead of
/// waited out: "noreply" — the server never answered the ClientHello; "stall" — the server's stream stopped
/// in the middle of a TLS record (the "freezes after 16 KB" throttling).
/// `onAnswer` is called once, with the first bytes from `b`.
func relay(_ a: Int32, _ b: Int32, idle: Int32 = 900, watch: Bool = false, onAnswer: (() -> Void)? = nil) -> (Int, Int, String) {
    var fds = [pollfd(fd: a, events: Int16(POLLIN), revents: 0),
               pollfd(fd: b, events: Int16(POLLIN), revents: 0)]
    var open = [true, true]
    var count = [0, 0]
    let bufSize = 256 * 1024
    let buf = UnsafeMutableRawPointer.allocate(byteCount: bufSize, alignment: 16)
    defer { buf.deallocate() }
    var tls = TLSRecordTracker()
    let started = Date()
    var lastDown = started, lastAny = started
    while open[0] || open[1] {
        for i in 0..<2 { fds[i].events = open[i] ? Int16(POLLIN) : 0; fds[i].revents = 0 }
        let limit = Double(open[0] && open[1] ? idle : 30)
        let r = poll(&fds, 2, watch ? 1000 : Int32(limit * 1000))
        if r < 0 { if errno == EINTR { continue }; return (count[0], count[1], "poll") }
        if r == 0 {
            if !watch { break }
            let now = Date()
            if count[1] == 0 && now.timeIntervalSince(started) > 6 { return (count[0], count[1], "noreply") }
            if tls.midRecord && now.timeIntervalSince(lastDown) > 5 { return (count[0], count[1], "stall") }
            if now.timeIntervalSince(lastAny) > limit { break }
            continue
        }
        for i in 0..<2 where open[i] && fds[i].revents != 0 {
            let src = fds[i].fd, dst = fds[1 - i].fd
            let n = recv(src, buf, bufSize, 0)
            if n < 0 {
                if errno == EINTR { continue }
                return (count[0], count[1], open[1 - i] ? "reset" : "")
            }
            if n == 0 {
                open[i] = false
                // client gave up and the server never answered: nothing more to wait for
                // (a client that waited a few seconds first was refused an answer; one that left at once
                // just changed its mind, e.g. a browser's spare connection)
                if i == 0 && count[1] == 0 {
                    return (count[0], count[1], watch && Date().timeIntervalSince(started) > 3 ? "noreply" : "")
                }
                shutdown(dst, SHUT_WR)
                continue
            }
            if i == 1 && count[1] == 0 { onAnswer?() }
            if watch {
                lastAny = Date()
                if i == 1 { lastDown = lastAny; tls.feed(UnsafeRawPointer(buf), n) }
            }
            var off = 0
            while off < n {
                let s = send(dst, buf + off, n - off, 0)
                if s < 0 {
                    if errno == EINTR { continue }
                    return (count[0], count[1], "reset")
                }
                off += s
            }
            count[i] += n
        }
    }
    return (count[0], count[1], "")
}

// MARK: - kernel TCP state

/// Next send / receive sequence numbers of a connected socket, from xnu's struct tcp_info.
func tcpSeq(_ fd: Int32) -> (snd: UInt32, rcv: UInt32)? {
    var buf = [UInt8](repeating: 0, count: 424)
    var len = socklen_t(buf.count)
    let r = getsockopt(fd, IPPROTO_TCP, 0x200, &buf, &len)
    guard r == 0, len >= 64 else { return nil }
    return buf.withUnsafeBytes {
        ($0.loadUnaligned(fromByteOffset: 52, as: UInt32.self),
         $0.loadUnaligned(fromByteOffset: 56, as: UInt32.self))
    }
}

// MARK: - raw packet injection

func csum16(_ data: [UInt8]) -> UInt16 {
    var s: UInt32 = 0
    var i = 0
    while i + 1 < data.count { s += UInt32(data[i]) << 8 | UInt32(data[i + 1]); i += 2 }
    if i < data.count { s += UInt32(data[i]) << 8 }
    while s >> 16 != 0 { s = (s & 0xFFFF) + (s >> 16) }
    return ~UInt16(s)
}

extension Array where Element == UInt8 {
    mutating func be16(_ v: UInt16) { append(UInt8(v >> 8)); append(UInt8(v & 0xFF)) }
    mutating func be32(_ v: UInt32) { be16(UInt16(v >> 16)); be16(UInt16(v & 0xFFFF)) }
    mutating func host16(_ v: UInt16) { Swift.withUnsafeBytes(of: v) { append(contentsOf: $0) } }
}

final class Injector {
    static let maxPayload = 1380
    private let fd: Int32
    private var hostOrder = true      // BSD raw sockets want ip_len/ip_off in host byte order
    private let lock = NSLock()
    let error: String?

    init() {
        let s = socket(AF_INET, SOCK_RAW, IPPROTO_RAW)
        if s >= 0 {
            setOpt(s, IPPROTO_IP, IP_HDRINCL, 1)
            error = nil
        } else {
            error = String(cString: strerror(errno))
        }
        fd = s
    }

    var ok: Bool { fd >= 0 }

    private func packet(src: String, sport: UInt16, dst: String, dport: UInt16, seq: UInt32, ack: UInt32,
                        payload: ArraySlice<UInt8>, ttl: UInt8, flags: UInt8, badsum: Bool, md5: Bool,
                        win: UInt16) -> [UInt8] {
        var opts = [UInt8]()
        if md5 {
            opts = [19, 18] + (0..<16).map { _ in UInt8.random(in: 0...255) } + [1, 1]
        }
        var tcp = [UInt8]()
        tcp.be16(sport); tcp.be16(dport); tcp.be32(seq); tcp.be32(ack)
        tcp.append(UInt8((20 + opts.count) / 4) << 4); tcp.append(flags)
        tcp.be16(win); tcp.be16(0); tcp.be16(0)
        tcp += opts
        tcp += payload
        var srcA = in_addr(), dstA = in_addr()
        inet_pton(AF_INET, src, &srcA); inet_pton(AF_INET, dst, &dstA)
        let srcB = withUnsafeBytes(of: srcA.s_addr) { Array($0) }
        let dstB = withUnsafeBytes(of: dstA.s_addr) { Array($0) }
        var pseudo = srcB + dstB
        pseudo += [0, 6]; pseudo.be16(UInt16(tcp.count))
        var c = csum16(pseudo + tcp)
        if badsum { c = c &+ 0x1F; if c == 0 { c = 0x1F } }
        tcp[16] = UInt8(c >> 8); tcp[17] = UInt8(c & 0xFF)
        let total = UInt16(20 + tcp.count)
        var ip: [UInt8] = [0x45, 0]
        if hostOrder { ip.host16(total) } else { ip.be16(total) }
        ip.be16(UInt16.random(in: 1...0xFFFF))
        if hostOrder { ip.host16(0x4000) } else { ip.be16(0x4000) }
        ip += [ttl, 6, 0, 0]
        ip += srcB + dstB
        return ip + tcp
    }

    func send(src: String, sport: UInt16, dst: String, dport: UInt16, seq: UInt32, ack: UInt32,
              payload: [UInt8], ttl: UInt8 = 64, flags: UInt8 = 0x18, badsum: Bool = false,
              md5: Bool = false, win: UInt16 = 2052) throws {
        guard var to = sockaddrIn(dst, 0) else { return }
        var off = 0
        repeat {
            let chunk = payload[off..<Swift.min(payload.count, off + Injector.maxPayload)]
            for attempt in 0..<2 {
                lock.lock()
                let pkt = packet(src: src, sport: sport, dst: dst, dport: dport, seq: seq &+ UInt32(off),
                                 ack: ack, payload: chunk, ttl: ttl, flags: flags, badsum: badsum,
                                 md5: md5, win: win)
                let r = pkt.withUnsafeBytes { p in
                    withUnsafePointer(to: &to) {
                        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                            sendto(fd, p.baseAddress!, pkt.count, 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                        }
                    }
                }
                let e = errno
                if r < 0 && e == EINVAL && attempt == 0 {
                    hostOrder.toggle()
                    lock.unlock()
                    Log.w("raw socket: switching ip_len byte order (hostOrder=\(hostOrder))")
                    continue
                }
                lock.unlock()
                if r < 0 { throw NetError.sys("sendto", e) }
                break
            }
            off += Injector.maxPayload
        } while off < payload.count
    }
}
