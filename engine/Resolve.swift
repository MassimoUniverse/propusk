import Darwin
import Foundation

// MARK: - DNS over HTTPS

/// The router/ISP resolver lies about blocked domains, so A records come from DoH.
/// The system resolver is only a last resort, and never for hostlist domains.
final class Resolver {
    private let urls = [
        "https://8.8.8.8/resolve?name=%@&type=A",
        "https://1.1.1.1/dns-query?name=%@&type=A",
        "https://8.8.4.4/resolve?name=%@&type=A",
        "https://1.0.0.1/dns-query?name=%@&type=A",
    ]
    private var cache = [String: (expires: Date, ips: [String])]()
    private let lock = NSLock()
    private let session: URLSession

    init() {
        let c = URLSessionConfiguration.ephemeral
        c.connectionProxyDictionary = [
            kCFNetworkProxiesHTTPEnable as String: false,
            kCFNetworkProxiesHTTPSEnable as String: false,
            kCFNetworkProxiesProxyAutoConfigEnable as String: false,
            kCFNetworkProxiesSOCKSEnable as String: false,
        ]
        c.timeoutIntervalForRequest = 5
        c.httpMaximumConnectionsPerHost = 8
        session = URLSession(configuration: c)
    }

    private enum Answer { case found([String], Int), nx }

    /// Ask all DoH servers at once and take the first usable answer. A pooled keep-alive
    /// connection that went stale after idle would otherwise stall a single request for seconds.
    private func race(_ q: String, timeout: Double) -> Answer? {
        let sem = DispatchSemaphore(value: 0)
        let lk = NSLock()
        var result: Answer? = nil
        var pending = urls.count
        for u in urls {
            guard let url = URL(string: String(format: u, q)) else { lk.lock(); pending -= 1; lk.unlock(); continue }
            var req = URLRequest(url: url, timeoutInterval: timeout)
            req.setValue("application/dns-json", forHTTPHeaderField: "accept")
            session.dataTask(with: req) { d, r, _ in
                var a: Answer? = nil
                if (r as? HTTPURLResponse)?.statusCode == 200, let d = d,
                   let js = try? JSONSerialization.jsonObject(with: d) as? [String: Any] {
                    let ans = (js["Answer"] as? [[String: Any]] ?? []).filter { ($0["type"] as? Int) == 1 }
                    let ips = ans.compactMap { $0["data"] as? String }.filter(isIPv4)
                    if !ips.isEmpty {
                        a = .found(ips, ans.compactMap { $0["TTL"] as? Int }.min() ?? 300)
                    } else if (js["Status"] as? Int) == 3 {
                        a = .nx
                    }
                }
                lk.lock()
                pending -= 1
                let first = result == nil && a != nil
                if first { result = a }
                let done = first || (pending == 0 && result == nil)
                lk.unlock()
                if done { sem.signal() }
            }.resume()
        }
        _ = sem.wait(timeout: .now() + timeout + 0.5)
        lk.lock(); defer { lk.unlock() }
        return result
    }

    func resolve(_ host: String, allowSystem: Bool = true) -> [String] {
        if isIPv4(host) { return [host] }
        let now = Date()
        lock.lock()
        let hit = cache[host]
        lock.unlock()
        if let h = hit, h.expires > now { return h.ips }
        let q = host.addingPercentEncoding(withAllowedCharacters: .urlHostAllowed) ?? host
        for timeout in [2.5, 5.0] {
            switch race(q, timeout: timeout) {
            case let .found(ips, ttl)?:
                lock.lock(); cache[host] = (now.addingTimeInterval(Double(max(300, ttl))), ips); lock.unlock()
                return ips
            case .nx?:
                return []
            case nil:
                Log.d("doh: no answer for \(host) in \(timeout)s")
            }
        }
        if let h = hit { return h.ips }  // stale cache beats a lying resolver
        if !allowSystem { Log.w("DoH failed for \(host)"); return [] }
        return systemResolve(host)
    }

    func systemResolve(_ host: String) -> [String] {
        var hints = addrinfo()
        hints.ai_family = AF_INET
        hints.ai_socktype = SOCK_STREAM
        var res: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, nil, &hints, &res) == 0 else { return [] }
        defer { freeaddrinfo(res) }
        var out = [String]()
        var p = res
        while let a = p {
            if let sa = a.pointee.ai_addr {
                sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { sin in
                    var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                    var addr = sin.pointee.sin_addr
                    inet_ntop(AF_INET, &addr, &buf, socklen_t(buf.count))
                    let s = String(cString: buf)
                    if !out.contains(s) { out.append(s) }
                }
            }
            p = a.pointee.ai_next
        }
        return out
    }
}

// MARK: - hostlist

/// File format:
///   # comment
///   [section] [strategy] [test=url,url] [via=socks5://…] [app="Process Name"] [capture] [feed=name]
///   domain [strategy] [ip=1.2.3.4,other.host]
/// app=  — a program that ignores the system proxy: its connections are captured transparently and get
///         the section's strategy (the name is matched as a prefix of the process name)
/// capture — capture connections to the section's domains transparently even without a program
/// feed=  — the section's domains come from a built-in, self-updating list (see Feeds.swift)
/// A domain covers its subdomains. ip= lists addresses (or hostnames resolved via DoH) to try
/// before the domain's own DNS answer — for services whose own IPs are blocked.
final class Hostlist {
    struct Entry { let strategy: Strategy?; let pins: [String]; let section: String?; let via: Upstream? }
    struct Section {
        let name: String
        var strategy: Strategy?
        var via: Upstream?
        var app: String?
        var capture = false
        var feed: String?
        var domains = [String]()
        /// Names to look up for the capture table when they differ from the domains themselves.
        var resolve = [String]()
    }
    /// Domains of a feed section: what to match and what to resolve. Set by Feeds before the first reload.
    var feedProvider: ((String) -> (domains: [String], resolve: [String])?)?
    var feedNames: [String] { lock.lock(); defer { lock.unlock() }; return sections.compactMap { $0.feed } }
    let path: String?
    private(set) var entries = [String: Entry]()
    private var sections = [Section]()
    /// Sections whose traffic is captured transparently.
    var captureSections: [Section] { lock.lock(); defer { lock.unlock() }; return sections.filter { $0.app != nil || $0.capture } }

    /// Split on blanks, keeping "quoted parts" together (quotes are dropped).
    static func tokens(_ line: String) -> [String] {
        var out = [String](), cur = "", quoted = false, has = false
        for ch in line {
            if ch == "\"" { quoted.toggle(); has = true; continue }
            if (ch == " " || ch == "\t") && !quoted {
                if has { out.append(cur); cur = ""; has = false }
                continue
            }
            cur.append(ch); has = true
        }
        if has { out.append(cur) }
        return out
    }
    private(set) var mtime: Date?
    private let lock = NSLock()
    var onChange: (() -> Void)?

    init(path: String?) {
        self.path = path
        reload()
    }

    var domains: [String] { lock.lock(); defer { lock.unlock() }; return entries.keys.sorted() }
    /// Domains that browsers should send through the proxy (held hosts are caught by the capture instead).
    var proxyDomains: [String] {
        lock.lock(); defer { lock.unlock() }
        return entries.filter { $0.value.strategy?.hold != true }.keys.sorted()
    }
    var version: Int { Int(mtime?.timeIntervalSince1970 ?? 0) }

    func reload(force: Bool = false) {
        guard let path = path,
              let attrs = try? FileManager.default.attributesOfItem(atPath: path),
              let m = attrs[.modificationDate] as? Date else { return }
        if m == mtime && !force { return }
        guard let text = try? String(contentsOfFile: path, encoding: .utf8) else { return }
        var out = [String: Entry]()
        var secStrategy: Strategy? = nil
        var secName: String? = nil
        var secVia: Upstream? = nil
        var secs = [Section]()
        for (n, raw) in text.components(separatedBy: .newlines).enumerated() {
            let line = raw.components(separatedBy: "#")[0]
            var parts = Hostlist.tokens(line)
            guard !parts.isEmpty else { continue }
            if parts[0].hasPrefix("[") {
                secName = parts[0].trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
                secStrategy = nil
                secVia = nil
                var sec = Section(name: secName!)
                for p in parts.dropFirst() {
                    if p.hasPrefix("via=") {
                        secVia = Upstream(String(p.dropFirst(4)))
                        if secVia == nil { Log.w("\(path):\(n + 1): bad via= (need socks5://user:pass@host:port)") }
                    } else if p.hasPrefix("app=") {
                        let a = String(p.dropFirst(4)).trimmingCharacters(in: .whitespaces)
                        if a.count >= 3 { sec.app = a } else { Log.w("\(path):\(n + 1): app= name is too short") }
                    } else if p == "capture" {
                        sec.capture = true
                    } else if p.hasPrefix("feed=") {
                        sec.feed = String(p.dropFirst(5)).lowercased()
                    } else if !p.contains("=") {
                        do { secStrategy = try Strategy(p) } catch { Log.w("\(path):\(n + 1): \(error)") }
                    }
                }
                sec.strategy = secStrategy
                sec.via = secVia
                if let f = sec.feed {
                    if let fd = feedProvider?(f) {
                        for d in fd.domains where out[d] == nil {
                            out[d] = Entry(strategy: secStrategy, pins: [], section: secName, via: secVia)
                            sec.domains.append(d)
                        }
                        sec.resolve = fd.resolve
                    } else if feedProvider != nil {
                        Log.w("\(path):\(n + 1): unknown feed: \(f)")
                    }
                }
                secs.append(sec)
                continue
            }
            let dom = parts.removeFirst().lowercased()
                .trimmingCharacters(in: CharacterSet(charactersIn: "*.")).lowercased()
            var strat: Strategy? = nil
            var pins = [String]()
            var via: Upstream? = nil
            for opt in parts {
                if opt.hasPrefix("via=") {
                    via = Upstream(String(opt.dropFirst(4)))
                    if via == nil { Log.w("\(path):\(n + 1): bad via=") }
                } else if opt.hasPrefix("ip=") {
                    pins += opt.dropFirst(3).split(separator: ",").map(String.init)
                } else {
                    do { strat = try Strategy(opt) } catch { Log.w("\(path):\(n + 1): \(error)") }
                }
            }
            out[dom] = Entry(strategy: strat ?? secStrategy, pins: pins, section: secName, via: via ?? secVia)
            if !secs.isEmpty {
                secs[secs.count - 1].domains.append(dom)
                if !secs[secs.count - 1].resolve.isEmpty { secs[secs.count - 1].resolve.append(dom) }
            }
        }
        lock.lock()
        entries = out
        sections = secs
        mtime = m
        lock.unlock()
        Log.i("hostlist: \(out.count) domains from \(path)")
        onChange?()
    }

    func match(_ host: String) -> Entry? {
        var h = host.lowercased()
        while h.hasSuffix(".") { h.removeLast() }
        lock.lock(); defer { lock.unlock() }
        while !h.isEmpty {
            if let e = entries[h] { return e }
            guard let dot = h.firstIndex(of: ".") else { break }
            h = String(h[h.index(after: dot)...])
        }
        return nil
    }
}

// MARK: - upstream SOCKS5 (for sites blocked by IP, where only a tunnel helps)

struct Upstream {
    let host: String
    let port: UInt16
    let user: String
    let pass: String

    init?(_ s: String) {
        guard let u = URLComponents(string: s), u.scheme?.lowercased() == "socks5",
              let h = u.host, let p = u.port else { return nil }
        host = h
        port = UInt16(p)
        user = u.user?.removingPercentEncoding ?? u.user ?? ""
        pass = u.password?.removingPercentEncoding ?? u.password ?? ""
    }

    var label: String { "socks5://\(host):\(port)" }

    /// TCP to the proxy, SOCKS5 handshake (user/pass if given), CONNECT host:port by name.
    func open(to target: String, _ tport: UInt16, resolver: Resolver, timeout: Double) throws -> Int32 {
        let ip = isIPv4(host) ? host : (resolver.resolve(host).first ?? host)
        let fd = try tcpConnect(ip, port, timeout: timeout)
        do {
            let auth = !user.isEmpty
            try sendAll(fd, auth ? [5, 2, 0, 2] : [5, 1, 0])
            let m = try recvExact(fd, 2, timeout: timeout)
            if m[1] == 2 {
                let u = Array(user.utf8), p = Array(pass.utf8)
                try sendAll(fd, [1, UInt8(u.count)] + u + [UInt8(p.count)] + p)
                let a = try recvExact(fd, 2, timeout: timeout)
                guard a[1] == 0 else { throw NetError(description: "upstream auth rejected") }
            } else if m[1] != 0 {
                throw NetError(description: "upstream: no acceptable auth method")
            }
            let name = Array(target.utf8)
            var req: [UInt8] = [5, 1, 0, 3, UInt8(name.count)] + name
            req.be16(tport)
            try sendAll(fd, req)
            let r = try recvExact(fd, 4, timeout: timeout)
            guard r[1] == 0 else { throw NetError(description: "upstream CONNECT failed (code \(r[1]))") }
            switch r[3] {
            case 1: _ = try recvExact(fd, 4 + 2, timeout: timeout)
            case 4: _ = try recvExact(fd, 16 + 2, timeout: timeout)
            case 3: let l = Int(try recvExact(fd, 1, timeout: timeout)[0]); _ = try recvExact(fd, l + 2, timeout: timeout)
            default: throw NetError(description: "upstream: bad reply")
            }
            return fd
        } catch {
            close(fd)
            throw error
        }
    }
}
