import Darwin
import Foundation

let engineVersion = "1.6.3"

struct Config {
    var listen = "127.0.0.1"
    var port: UInt16 = 1080
    var strategy = "fake_badseq_md5_splitkw_tlsreckw"
    var hostlist: String? = nil
    var all = false
    var firstWait = 2.0
    var connectTimeout = 4.0
    /// Strategy without fake packets, tried when the section's own strategy gets no answer ("none" = off).
    var fallback = "seqovl1_splitkw_tlsreckw"
    var helloWait = 2.5                  // how long the server may stay silent before the hello is re-sent
    var stateFile: String? = nil
    var manageSystemProxy = false
    var capturePort: UInt16 = 0          // transparent port for pf-redirected connections (0 = off, needs root)
}

// MARK: - stats

final class Stats {
    private let lock = NSLock()
    let started = Date()
    private(set) var conns = 0, active = 0, desync = 0, errors = 0
    private var recent = [[String: Any]]()

    func begin() { lock.lock(); conns += 1; active += 1; lock.unlock() }
    func end() { lock.lock(); active -= 1; lock.unlock() }
    func addDesync() { lock.lock(); desync += 1; lock.unlock() }
    func addError() { lock.lock(); errors += 1; lock.unlock() }
    func add(_ r: [String: Any]) {
        lock.lock(); recent.append(r); if recent.count > 200 { recent.removeFirst(recent.count - 200) }; lock.unlock()
    }
    func snapshot(_ n: Int) -> [[String: Any]] { lock.lock(); defer { lock.unlock() }; return Array(recent.suffix(n)) }
}

// MARK: - system proxy (PAC) control, needs root

final class SystemProxy {
    let port: UInt16
    let statePath: String?
    private(set) var enabled = true
    private let lock = NSLock()

    init(port: UInt16, statePath: String?) {
        self.port = port
        self.statePath = statePath
        if let p = statePath, let d = FileManager.default.contents(atPath: p),
           let js = try? JSONSerialization.jsonObject(with: d) as? [String: Any],
           let e = js["enabled"] as? Bool {
            enabled = e
        }
    }

    private func run(_ args: [String]) -> String {
        let r = runTool("/usr/sbin/networksetup", args, mergeErrors: false)
        return r.code == -1 ? "" : r.out
    }

    /// Network services bound to a real interface (Wi-Fi, Ethernet, iPhone USB); skips VPN profiles.
    func services() -> [String] {
        var out = [String](), name: String? = nil
        for line in run(["-listnetworkserviceorder"]).components(separatedBy: "\n") {
            if line.hasPrefix("("), let r = line.range(of: ") "), line.first == "(" , line.dropFirst().first?.isNumber == true {
                name = String(line[r.upperBound...])
            } else if line.contains("Device: "), let n = name {
                let dev = line.components(separatedBy: "Device: ").last?.trimmingCharacters(in: CharacterSet(charactersIn: ") ")) ?? ""
                if !dev.isEmpty && !n.hasPrefix("*") { out.append(n) }
                name = nil
            }
        }
        return out
    }

    func pacURL(_ version: Int) -> String { "http://127.0.0.1:\(port)/proxy.pac?v=\(version)" }

    /// Point every service at our PAC (only where it differs).
    func apply(version: Int) {
        lock.lock(); defer { lock.unlock() }
        guard enabled else { return }
        let url = pacURL(version)
        for s in services() {
            let cur = run(["-getautoproxyurl", s])
            if cur.contains("URL: \(url)\n") && cur.contains("Enabled: Yes") { continue }
            _ = run(["-setautoproxyurl", s, url])
            Log.i("PAC on for \(s)")
        }
    }

    func remove() {
        lock.lock(); defer { lock.unlock() }
        for s in services() where run(["-getautoproxyurl", s]).contains("127.0.0.1:\(port)/proxy.pac") {
            _ = run(["-setautoproxystate", s, "off"])
            Log.i("PAC off for \(s)")
        }
    }

    func setEnabled(_ on: Bool, version: Int) {
        lock.lock()
        enabled = on
        if let p = statePath {
            let d = try? JSONSerialization.data(withJSONObject: ["enabled": on])
            FileManager.default.createFile(atPath: p, contents: d)
        }
        lock.unlock()
        if on { apply(version: version) } else { remove() }
    }
}

// MARK: - server

final class Server {
    let cfg: Config
    let inj = Injector()
    let resolver = Resolver()
    let hostlist: Hostlist
    let defaultStrategy: Strategy
    let stats = Stats()
    let sys: SystemProxy?
    private(set) var capture: Capture?
    private var feeds: Feeds?
    private var dead = [String: Date]()
    private let deadLock = NSLock()
    /// The strategy to fall back on when the main one is met with silence (nil = off).
    let fallback: Strategy?
    // The provider's "strict mode": for five minutes every connection that carries a fake packet is
    // killed and its address blocked. Seen as hellos going unanswered on several sites at once.
    private let modeLock = NSLock()
    private var silences = [(at: Date, host: String)]()   // no answer to the main strategy, an answer to the fallback
    private var answers = [Date]()                        // main strategy was answered
    private var strictUntil = Date.distantPast
    private var fallbackBad = [String: Date]()            // hosts the fallback does not open
    private var latchHosts = Set<String>()                // the sites whose silence switched strict mode on
    private var nextCanary = Date.distantPast             // when to try the main strategy again on one of them
    private(set) var held = 0, retried = 0
    private let silent = SilentAddresses()

    init(_ cfg: Config) throws {
        self.cfg = cfg
        defaultStrategy = try Strategy(cfg.strategy)
        let fb = try Strategy(cfg.fallback)
        fallback = fb.none ? nil : fb
        hostlist = Hostlist(path: cfg.hostlist)
        let dir = cfg.stateFile.map { ($0 as NSString).deletingLastPathComponent }
        feeds = Feeds(hostlist: hostlist, statePath: dir.map { $0 + "/feeds.json" })
        hostlist.reload(force: true)                      // again, now that feed sections can be filled in
        sys = cfg.manageSystemProxy ? SystemProxy(port: cfg.port, statePath: cfg.stateFile) : nil
        if cfg.capturePort != 0 && geteuid() == 0 {
            capture = Capture(server: self, port: cfg.capturePort, statePath: dir.map { $0 + "/capture.json" })
            capture?.enabled = sys?.enabled ?? true
        }
        hostlist.onChange = { [weak self] in
            guard let self = self else { return }
            self.capture?.configure(self.hostlist.captureSections)
            guard let sys = self.sys else { return }
            let v = self.hostlist.version
            DispatchQueue.global().async { sys.apply(version: v) }
        }
    }

    // ---- strict mode ----
    var strictLeft: Int {
        modeLock.lock(); defer { modeLock.unlock() }
        return max(0, Int(strictUntil.timeIntervalSinceNow.rounded(.up)))
    }

    /// Which strategy goes first for `host`, and which is kept for the second try.
    private func order(_ main: Strategy, host: String) -> (first: Strategy, second: Strategy?) {
        guard let fb = fallback, fb.spec != main.spec, !main.none else { return (main, nil) }
        modeLock.lock()
        let now = Date()
        let strict = now < strictUntil, bad = (fallbackBad[host] ?? .distantPast) > now
        let canary = strict && !bad && now >= nextCanary && latchHosts.contains(host)
        modeLock.unlock()
        if !strict || bad { return (main, fb) }
        // Once a minute one connection to a site that was hit tries the main strategy first: an answer means
        // the strict mode is over (or never was — a network hiccup looks the same). Only for sites with a
        // spare address, because in strict mode a failed try gets the address blocked for a couple of minutes.
        if canary, resolver.resolve(host, allowSystem: false).count >= 2 {
            modeLock.lock(); nextCanary = Date().addingTimeInterval(60); modeLock.unlock()
            return (main, fb)
        }
        return (fb, main)
    }

    /// The main strategy was answered on `host`, or met with silence where the fallback then got an answer.
    /// Silence alone says nothing: a server that is down is silent too, and a program may keep knocking on it.
    private func noteMain(silent: Bool, host: String) {
        modeLock.lock(); defer { modeLock.unlock() }
        let now = Date()
        silences.removeAll { now.timeIntervalSince($0.at) > 20 }
        answers.removeAll { now.timeIntervalSince($0) > 20 }
        if !silent {
            answers.append(now)
            if now < strictUntil, latchHosts.contains(host) {
                strictUntil = now
                silences.removeAll()
                Log.i("\(host) answers the main strategy again: strict mode is over, back to the usual order")
            }
            return
        }
        silences.append((now, host))
        let hosts = Set(silences.map { $0.host })
        if now >= strictUntil, silences.count >= 3, hosts.count >= 2, silences.count > 2 * answers.count {
            strictUntil = now.addingTimeInterval(300)
            latchHosts = hosts
            nextCanary = now.addingTimeInterval(20)       // the first look is early: a network hiccup is over by then
            silences.removeAll()
            Log.w("hellos sent with fake packets go unanswered on \(hosts.count) sites at once — the provider's strict mode. For up to 5 minutes \(fallback?.spec ?? "-") goes first")
        }
    }

    /// In strict mode the fallback went first on `host`, got silence, and the main strategy then worked.
    private func noteFallbackBad(_ host: String) {
        modeLock.lock(); fallbackBad[host] = Date().addingTimeInterval(600); modeLock.unlock()
    }

    /// Send the client's hello upstream. If the server stays silent, connect again (`reconnect`) and send it
    /// with the other strategy — the client never notices. Returns the mode tag of the attempt that stands.
    private func sendHello(up: inout Int32, client c: Int32, data: [UInt8], main: Strategy, host: String, ip: inout String,
                           port: UInt16, retry: Bool, rec: inout [String: Any], reconnect: () throws -> (Int32, String)) throws -> String {
        let isTLS = targetInfo(data)?.kind == "tls"
        let (first, second) = retry && isTLS ? order(main, host: host) : (main, nil)
        var mode = try desyncSend(up: up, data: data, st: first, inj: inj, dst: ip, dport: port)
        guard let second = second else { return mode }
        let mainFirst = first.spec == main.spec
        switch waitReply(up: up, client: c, timeout: cfg.helloWait) {
        case .answered:
            if mainFirst { noteMain(silent: false, host: host) }
            return mode
        case .clientData, .clientGone:
            return mode
        case .silent:
            break
        }
        setDead("\(ip):\(port)", true)                    // in strict mode the address is blocked for a while now
        let (fd, ip2): (Int32, String)
        do { (fd, ip2) = try reconnect() } catch {
            Log.d("\(host): no answer with \(first.spec), and the second try could not connect: \(error)")
            return mode
        }
        close(up)
        up = fd
        ip = ip2
        rec["ip"] = ip2
        rec["retry"] = second.spec
        modeLock.lock(); retried += 1; modeLock.unlock()
        mode = try desyncSend(up: up, data: data, st: second, inj: inj, dst: ip2, dport: port)
        if waitReply(up: up, client: c, timeout: cfg.helloWait) == .answered, hasData(up) {
            if mainFirst { noteMain(silent: true, host: host) } else { noteFallbackBad(host) }
        }
        return mode
    }

    // ---- upstream connect with pinned IPs and a dead-IP cache ----
    private func isDead(_ key: String) -> Bool {
        deadLock.lock(); defer { deadLock.unlock() }
        if let t = dead[key], t > Date() { return true }
        return false
    }
    private func setDead(_ key: String, _ yes: Bool) {
        deadLock.lock(); dead[key] = yes ? Date().addingTimeInterval(600) : nil; deadLock.unlock()
    }

    /// `anyway`: also to an address that has stopped answering (see SilentAddresses).
    func connectUpstream(_ host: String, _ port: UInt16, pins: [String], listed: Bool, anyway: Bool = false) throws -> (Int32, String) {
        var ips = [String]()
        for p in pins { ips += isIPv4(p) ? [p] : resolver.resolve(p, allowSystem: false) }
        if pins.isEmpty { ips += resolver.resolve(host, allowSystem: !listed).shuffled() }
        var seen = Set<String>()
        ips = ips.filter { seen.insert($0).inserted }
        if ips.isEmpty { throw NetError(description: "cannot resolve \(host)") }
        let alive = ips.filter { !isDead("\($0):\(port)") }
        var last: Error = NetError.timeout
        for ip in (alive.isEmpty ? ips : alive).prefix(3) {
            if !anyway && !silent.admits("\(ip):\(port)") {
                last = NetError(description: "\(ip) does not answer")
                continue
            }
            do {
                let fd = try tcpConnect(ip, port, timeout: cfg.connectTimeout)
                setDead("\(ip):\(port)", false)
                return (fd, ip)
            } catch let e as NetError {
                last = e
                if e.description == NetError.timeout.description { setDead("\(ip):\(port)", true) }
                Log.d("connect \(host) (\(ip)):\(port) failed: \(e)")
            }
        }
        if !pins.isEmpty { return try connectUpstream(host, port, pins: [], listed: listed, anyway: anyway) }
        throw last
    }

    // ---- client's first payload ----
    func readFirst(_ c: Int32) -> [UInt8] {
        guard var data = try? recvSome(c, timeout: cfg.firstWait), !data.isEmpty else { return [] }
        let deadline = Date().addingTimeInterval(1)
        if data[0] == 0x16 && data.count >= 5 {
            let need = 5 + (Int(data[3]) << 8 | Int(data[4]))
            while data.count < need, Date() < deadline,
                  let d = try? recvSome(c, timeout: max(0.05, deadline.timeIntervalSinceNow)), !d.isEmpty { data += d }
        } else if startsWithHTTPMethod(data) {
            while findBytes(data, [13, 10, 13, 10]) == nil, data.count < 65536, Date() < deadline,
                  let d = try? recvSome(c, timeout: max(0.05, deadline.timeIntervalSinceNow)), !d.isEmpty { data += d }
        }
        return data
    }

    // ---- SOCKS5 ----
    typealias Reply = (Bool, Int32) -> Void
    private func socks5(_ c: Int32) throws -> (String, UInt16, String?, Reply, [UInt8]) {
        let t = 15.0
        let hdr = try recvExact(c, 2, timeout: t)
        let methods = try recvExact(c, Int(hdr[1]), timeout: t)
        var user: String? = nil
        if methods.contains(2) {
            try sendAll(c, [5, 2])
            let v = try recvExact(c, 1, timeout: t)[0]
            let ul = Int(try recvExact(c, 1, timeout: t)[0])
            user = String(decoding: try recvExact(c, ul, timeout: t), as: UTF8.self)
            let pl = Int(try recvExact(c, 1, timeout: t)[0])
            _ = try recvExact(c, pl, timeout: t)
            try sendAll(c, [v, 0])
        } else if methods.contains(0) {
            try sendAll(c, [5, 0])
        } else {
            try sendAll(c, [5, 0xFF]); throw NetError(description: "no socks auth method")
        }
        let req = try recvExact(c, 4, timeout: t)
        var host: String
        switch req[3] {
        case 1: host = try recvExact(c, 4, timeout: t).map(String.init).joined(separator: ".")
        case 3: host = String(decoding: try recvExact(c, Int(try recvExact(c, 1, timeout: t)[0]), timeout: t), as: UTF8.self)
        case 4: _ = try recvExact(c, 16, timeout: t); host = "ipv6"
        default: throw NetError(description: "bad atyp")
        }
        let pb = try recvExact(c, 2, timeout: t)
        let port = UInt16(pb[0]) << 8 | UInt16(pb[1])
        if req[1] != 1 {
            try? sendAll(c, [5, 7, 0, 1, 0, 0, 0, 0, 0, 0]); throw NetError(description: "socks cmd \(req[1])")
        }
        let reply: Reply = { ok, up in
            if ok, let (ip, p) = localAddress(up) {
                var b: [UInt8] = [5, 0, 0, 1] + ip.split(separator: ".").compactMap { UInt8($0) }
                b.be16(p)
                try? sendAll(c, b)
            } else {
                try? sendAll(c, [5, 4, 0, 1, 0, 0, 0, 0, 0, 0])
            }
        }
        return (host, port, user, reply, [])
    }

    // ---- HTTP: CONNECT, plain proxy, local pages ----
    private func http(_ c: Int32) throws -> (String, UInt16, String?, Reply, [UInt8])? {
        var buf = [UInt8]()
        var hdrEnd: Int? = nil
        while hdrEnd == nil {
            let d = try recvSome(c, timeout: 15)
            if d.isEmpty { throw NetError(description: "eof in headers") }
            buf += d
            hdrEnd = findBytes(buf, [13, 10, 13, 10])
            if buf.count > 65536 { throw NetError(description: "headers too long") }
        }
        let head = String(decoding: buf[0..<hdrEnd!], as: UTF8.self)
        let rest = Array(buf[(hdrEnd! + 4)...])
        let lines = head.components(separatedBy: "\r\n")
        let rl = lines[0].split(separator: " ").map(String.init)
        guard rl.count >= 2 else { throw NetError(description: "bad request line") }
        let method = rl[0], target = rl[1], proto = rl.count > 2 ? rl[2] : "HTTP/1.1"
        var hdrs = [String: String]()
        for l in lines.dropFirst() {
            if let i = l.firstIndex(of: ":") {
                hdrs[l[..<i].trimmingCharacters(in: .whitespaces).lowercased()] = l[l.index(after: i)...].trimmingCharacters(in: .whitespaces)
            }
        }
        var user: String? = nil
        // the menu's own checks say so, to stay out of the list of recent connections
        Thread.current.threadDictionary["propusk.probe"] = hdrs["x-propusk-probe"] != nil ? true : nil
        if let a = hdrs["proxy-authorization"], a.lowercased().hasPrefix("basic "),
           let d = Data(base64Encoded: String(a.dropFirst(6))), let s = String(data: d, encoding: .utf8) {
            user = s.components(separatedBy: ":").first
        }
        if method == "CONNECT" {
            guard let colon = target.lastIndex(of: ":") else { throw NetError(description: "bad CONNECT") }
            let host = target[..<colon].trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
            let port = UInt16(target[target.index(after: colon)...]) ?? 443
            let reply: Reply = { ok, _ in
                try? sendAll(c, Array((ok ? "HTTP/1.1 200 Connection established\r\n\r\n"
                                          : "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n").utf8))
            }
            return (host, port, user, reply, rest)
        }
        if target.hasPrefix("http://") {
            let afterScheme = target.dropFirst(7)
            let hp = afterScheme.split(separator: "/", maxSplits: 1, omittingEmptySubsequences: false)
            let path = hp.count > 1 ? String(hp[1]) : ""
            let hostPort = hp[0].split(separator: ":")
            let host = String(hostPort[0])
            let port = hostPort.count > 1 ? UInt16(hostPort[1]) ?? 80 : 80
            var nl = ["\(method) /\(path) \(proto)"]
            for l in lines.dropFirst() {
                let k = l.components(separatedBy: ":")[0].trimmingCharacters(in: .whitespaces).lowercased()
                if ["proxy-connection", "connection", "keep-alive", "proxy-authorization"].contains(k) { continue }
                nl.append(l)
            }
            nl.append("Connection: close")
            let first = Array((nl.joined(separator: "\r\n") + "\r\n\r\n").utf8) + rest
            let reply: Reply = { ok, _ in
                if !ok { try? sendAll(c, Array("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n".utf8)) }
            }
            return (host, port, user, reply, first)
        }
        localPage(c, method: method, target: target, hdrs: hdrs)
        return nil
    }

    private func respond(_ c: Int32, _ code: String, _ ctype: String, _ body: [UInt8]) {
        let h = "HTTP/1.1 \(code)\r\nContent-Type: \(ctype)\r\nContent-Length: \(body.count)\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n"
        try? sendAll(c, Array(h.utf8) + body)
    }

    func statusJSON() -> [String: Any] {
        [
            "version": engineVersion,
            "uptime": Int(Date().timeIntervalSince(stats.started)),
            "raw_socket": inj.ok,
            "raw_error": inj.error ?? "",
            "strategy": defaultStrategy.spec,
            "enabled": sys?.enabled ?? false,
            "manages_proxy": sys != nil,
            "connections": stats.conns, "active": stats.active,
            "desync": stats.desync, "errors": stats.errors,
            "domains": hostlist.proxyDomains.count,
            "fallback": fallback?.spec ?? "",
            "strict_left": strictLeft,
            "held": held, "retried": retried, "silent": silent.count, "refused": silent.refused,
            "hostlist": cfg.hostlist ?? "",
            "pid": Int(getpid()),
            "fds": openDescriptors(),
            "capture": capture?.status() ?? ["active": false, "error": "", "self_test": "off", "apps": [String](), "running": [String](), "addresses": 0],
        ]
    }

    private func localPage(_ c: Int32, method: String, target: String, hdrs: [String: String]) {
        let path = target.components(separatedBy: "?")[0]
        let isAPI = path.hasPrefix("/api/")
        if isAPI && hdrs["x-propusk"] != "1" {  // custom header: a web page cannot send it without CORS preflight
            respond(c, "403 Forbidden", "text/plain", Array("forbidden\n".utf8)); return
        }
        switch (method, path) {
        case (_, "/proxy.pac"):
            respond(c, "200 OK", "application/x-ns-proxy-autoconfig", Array(pac().utf8))
        case (_, "/status"):
            let d = (try? JSONSerialization.data(withJSONObject: statusJSON(), options: [.prettyPrinted, .sortedKeys])) ?? Data()
            respond(c, "200 OK", "application/json", Array(d))
        case ("GET", "/api/recent"):
            let d = (try? JSONSerialization.data(withJSONObject: stats.snapshot(60))) ?? Data()
            respond(c, "200 OK", "application/json", Array(d))
        case ("GET", "/api/capture"):
            let d = (try? JSONSerialization.data(withJSONObject: capture?.details() ?? [:], options: [.prettyPrinted, .sortedKeys])) ?? Data()
            respond(c, "200 OK", "application/json", Array(d))
        case ("POST", "/api/enable"), ("POST", "/api/disable"):
            guard let sys = sys else {
                respond(c, "409 Conflict", "text/plain", Array("system proxy is not managed by this engine\n".utf8)); return
            }
            let on = path == "/api/enable"
            hostlist.reload()
            sys.setEnabled(on, version: hostlist.version)
            capture?.setEnabled(on)
            respond(c, "200 OK", "application/json", Array("{\"enabled\":\(on)}".utf8))
        case ("POST", "/api/reload"):
            hostlist.reload()
            respond(c, "200 OK", "application/json", Array("{\"domains\":\(hostlist.domains.count)}".utf8))
        default:
            respond(c, "200 OK", "text/plain", Array("propusk \(engineVersion)\n".utf8))
        }
    }

    func pac() -> String {
        hostlist.reload()
        let proxy = "PROXY \(cfg.listen):\(cfg.port); DIRECT"
        let cond = cfg.all ? "true" : hostlist.proxyDomains
            .map { "dnsDomainIs(h, \".\($0)\") || h == \"\($0)\"" }.joined(separator: " ||\n    ")
        return """
        function FindProxyForURL(url, host) {
          var h = host.toLowerCase();
          if (url.substring(0, 6) != "https:" && url.substring(0, 4) != "wss:") return "DIRECT";
          if (\(cond.isEmpty ? "false" : cond))
            return "\(proxy)";
          return "DIRECT";
        }

        """
    }

    // ---- one client connection ----
    func handle(_ c: Int32) {
        stats.begin()
        let t0 = Date()
        var rec: [String: Any] = ["t": Int(t0.timeIntervalSince1970)]
        var up: Int32 = -1
        defer {
            if up >= 0 { close(up) }
            close(c)
            stats.end()
            rec["ms"] = Int(Date().timeIntervalSince(t0) * 1000)
            if let host = rec["host"] {
                if (rec["user"] as? Bool) != true { stats.add(rec) }       // not the picker's forced probes
                let strat = rec["strategy"] as? String ?? "none"
                let err = rec["error"] as? String
                let again = (rec["retry"] as? String).map { " retry=\($0)" } ?? ""
                let line = "\(host):\(rec["port"] ?? "") ip=\(rec["ip"] ?? "-") connect=\(rec["cms"] ?? "-")ms strat=\(strat)\(again) mode=\(rec["mode"] ?? "-") up=\(rec["up"] ?? "-") down=\(rec["down"] ?? "-") \(rec["ms"]!)ms" + (err.map { " ERR \($0)" } ?? "")
                if strat != "none" || err != nil { Log.i(line) } else { Log.d(line) }
            } else if let e = rec["error"] {
                Log.d("client: \(e)")
            }
        }
        do {
            var p = pollfd(fd: c, events: Int16(POLLIN), revents: 0)
            guard poll(&p, 1, 15000) > 0 else { return }
            var b: UInt8 = 0
            guard recv(c, &b, 1, MSG_PEEK) == 1 else { return }
            let parsed = b == 5 ? try socks5(c) : try http(c)
            guard let (host, port, user, reply, early) = parsed else { return }
            rec["host"] = host; rec["port"] = Int(port)
            if !(user ?? "").isEmpty || Thread.current.threadDictionary["propusk.probe"] != nil { rec["user"] = true }
            let entry = hostlist.match(host)
            if let sec = entry?.section { rec["section"] = sec }
            var strat: Strategy
            if let u = user, !u.isEmpty {
                do { strat = try Strategy(u) } catch { Log.w("\(error)"); reply(false, -1); return }
            } else if entry != nil || cfg.all {
                strat = entry?.strategy ?? defaultStrategy
            } else {
                strat = try Strategy("none")
            }
            rec["strategy"] = strat.spec
            if host == "ipv6" { reply(false, -1); rec["error"] = "ipv6 unsupported"; return }
            if strat.hold && port != 80 {
                // a host whose hello must not be seen on the wire: refuse here, nothing leaves the Mac
                modeLock.lock(); held += 1; modeLock.unlock()
                rec["error"] = "held"
                reply(false, -1)
                return
            }
            if let via = entry?.via, (user ?? "").isEmpty {
                // tunnel: blocked by IP, no desync can help — hand the whole connection to the upstream proxy
                rec["strategy"] = "via"
                rec["ip"] = via.label
                let tc = Date()
                do {
                    up = try via.open(to: host, port, resolver: resolver, timeout: cfg.connectTimeout + 4)
                } catch {
                    rec["error"] = "upstream: \(error)"
                    stats.addError()
                    reply(false, -1)
                    return
                }
                rec["cms"] = Int(Date().timeIntervalSince(tc) * 1000)
                reply(true, up)
                rec["mode"] = "tunnel"
                let (u, d, err) = relay(c, up)
                rec["up"] = u
                rec["down"] = d
                if !err.isEmpty { rec["error"] = err }
                return
            }
            let tc = Date()
            let forced = !(user ?? "").isEmpty                    // «Подобрать» and the like: measured as it is
            do {
                let (fd, ip) = try connectUpstream(host, port, pins: entry?.pins ?? [], listed: entry != nil, anyway: forced)
                up = fd
                rec["ip"] = ip
                if let cap = capture, let sec = entry?.section, (user ?? "").isEmpty,
                   hostlist.captureSections.contains(where: { $0.name == sec }) {
                    cap.learn(ip: ip, section: sec, host: host, why: "address of \(host)")
                }
                rec["cms"] = Int(Date().timeIntervalSince(tc) * 1000)
            } catch {
                rec["error"] = "connect: \(error)"
                stats.addError()
                reply(false, -1)
                return
            }
            reply(true, up)
            let data = early.isEmpty ? readFirst(c) : early
            if !data.isEmpty {
                var ip = rec["ip"] as! String
                let pins = entry?.pins ?? [], listed = entry != nil
                // strategies forced by «Подобрать» are measured as they are, without a second try
                let mode = try sendHello(up: &up, client: c, data: data, main: strat, host: host, ip: &ip, port: port,
                                         retry: !forced && listed, rec: &rec) {
                    try self.connectUpstream(host, port, pins: pins, listed: listed, anyway: true)
                }
                rec["mode"] = mode
                if mode == "desync" { stats.addDesync() }
            }
            let key = "\(rec["ip"] as? String ?? ""):\(port)"
            let (u, d, err) = relay(c, up, onAnswer: { self.silent.answered(key) })
            rec["up"] = u + data.count
            rec["down"] = d
            if !err.isEmpty { rec["error"] = err }
            // sent a hello, got nothing back for seconds: this IP is filtered — avoid it for a while
            // (not for strategies forced by «Подобрать»: a failing candidate says nothing about the IP)
            if d == 0 && !data.isEmpty && !strat.none && !forced && Date().timeIntervalSince(t0) > 3, let ip = rec["ip"] as? String {
                setDead("\(ip):\(port)", true)
                if data[0] == 0x16 { silent.silent(key, start: tc) }
                Log.i("no reply from \(ip) for \(host), avoiding it for 10 min")
            }
        } catch {
            rec["error"] = "\(error)"
        }
    }

    // ---- one transparently captured connection (redirected here by pf) ----
    func handleCaptured(_ c: Int32) {
        guard let cap = capture, let (peerIP, peerPort) = peerAddress(c), let (localIP, localPort) = localAddress(c) else {
            close(c)
            return
        }
        cap.began(port: peerPort)
        defer { cap.ended(port: peerPort) }
        guard let orig = cap.pf.originalDestination(peerIP: peerIP, peerPort: peerPort, localIP: localIP, localPort: localPort) else {
            Log.w("capture: cannot find the original destination of a redirected connection")
            close(c)
            return
        }
        if orig.ip == PF.testIP { cap.noteSelfTest(method: orig.method); close(c); return }
        if orig.ip == "127.0.0.1" || orig.ip == localIP && orig.port == localPort { close(c); return }   // never loop

        stats.begin()
        let t0 = Date()
        var up: Int32 = -1
        var line = ""
        var err: String? = nil
        var strat = (try? Strategy("none"))!
        var rec: [String: Any] = ["t": Int(t0.timeIntervalSince1970), "ip": orig.ip, "port": Int(orig.port), "captured": true]
        defer {
            if up >= 0 { close(up) }
            close(c)
            stats.end()
            let ms = Int(Date().timeIntervalSince(t0) * 1000)
            let msg = "captured \(line) \(ms)ms" + (err.map { " ERR \($0)" } ?? "")
            if !strat.none || strat.hold || err != nil { Log.i(msg) } else { Log.d(msg) }
            rec["ms"] = ms
            rec["strategy"] = strat.spec
            if let e = err { rec["error"] = e }
            if rec["host"] != nil && rec["app"] != nil { stats.add(rec) }
        }
        let owner = cap.section(forClientPort: peerPort)          // the listed program, if it is one of them
        let data = readFirst(c)
        let info = data.isEmpty ? nil : targetInfo(data)
        let host = info?.name
        let entry = host.flatMap { hostlist.match($0) }
        // Hostlist sites get their strategy. Anything else a captured program talks to is sent as is — a fake
        // breaks some healthy servers — and watched: if it dies the DPI way, the program's strategy takes over.
        var via = entry?.via
        var auto: String? = nil                                   // "plain" / "desync" for hosts outside the list
        if entry != nil {
            strat = entry?.strategy ?? defaultStrategy
        } else if let o = owner, let h = host, info?.kind == "tls" {
            if cap.autoDesync(h, ip: orig.ip) {
                strat = o.0.strategy ?? defaultStrategy
                via = o.0.via
                auto = "desync"
            } else {
                auto = "plain"
            }
        }
        let who = owner.map { "[\($0.1)] " } ?? ""
        if let h = host { rec["host"] = h }
        if let o = owner { rec["app"] = o.0.app ?? o.1; rec["section"] = o.0.name }
        line = "\(who)\(host ?? "-") \(orig.ip):\(orig.port) strat=\(via != nil ? "via" : strat.spec)\(auto == "desync" ? " (auto)" : "")"
        if let o = owner { cap.learn(ip: orig.ip, section: o.0.name, host: host, why: "from \(o.1)") }
        if strat.hold {
            if info?.kind == "tls" {
                // this hello must not be seen on the wire: swallow it and let the program run into its own
                // timeout, exactly as if the host were silent
                modeLock.lock(); held += 1; modeLock.unlock()
                line += " mode=held"
                waitClose(c, max: 30)
                return
            }
            strat = (try? Strategy("none"))!                      // plain HTTP to the same host is harmless
        }
        var key = ""                                              // the address that has to answer, if it is a direct one
        do {
            if let via = via {
                up = try via.open(to: host ?? orig.ip, orig.port, resolver: resolver, timeout: cfg.connectTimeout + 4)
                if !data.isEmpty { try sendAll(up, data) }
                line += " mode=tunnel"
            } else {
                var ip = orig.ip
                if info?.kind != "tls" || silent.admits("\(orig.ip):\(orig.port)") {
                    up = try tcpConnect(orig.ip, orig.port, timeout: cfg.connectTimeout + 2)
                } else if let h = host, let e = entry {
                    (up, ip) = try connectUpstream(h, orig.port, pins: e.pins, listed: true)
                } else {
                    throw NetError(description: "refused: does not answer")
                }
                if !data.isEmpty {
                    let mode = try sendHello(up: &up, client: c, data: data, main: strat, host: host ?? orig.ip, ip: &ip,
                                             port: orig.port, retry: entry != nil || auto == "desync", rec: &rec) {
                        // the program asked for this very address, but for a listed site any of its addresses will do
                        if let h = host, let e = entry { return try self.connectUpstream(h, orig.port, pins: e.pins, listed: true, anyway: true) }
                        return (try tcpConnect(orig.ip, orig.port, timeout: self.cfg.connectTimeout + 2), orig.ip)
                    }
                    line += " mode=\(mode)" + ((rec["retry"] as? String).map { " retry=\($0)" } ?? "")
                    if mode == "desync" { stats.addDesync() }
                }
                key = "\(ip):\(orig.port)"
            }
            let (u, d, e) = relay(c, up, watch: auto != nil && via == nil, onAnswer: { if !key.isEmpty { self.silent.answered(key) } })
            if d == 0, !key.isEmpty, info?.kind == "tls", Date().timeIntervalSince(t0) > 4 { silent.silent(key, start: t0) }
            line += " up=\(u + data.count) down=\(d)"
            rec["up"] = u + data.count; rec["down"] = d
            if e == "noreply" || e == "stall", let h = host, auto != nil {
                cap.autoFailed(h, withDesync: auto == "desync", how: e, bytes: d)
                err = e
            } else {
                if auto == "desync", via == nil, d > 0, rec["retry"] == nil, let h = host { cap.autoWorked(h, ip: orig.ip) }
                if !e.isEmpty { err = e }
            }
        } catch {
            err = "\(error)"
            stats.addError()
        }
    }

    private func listenSocket(_ ip: String, _ port: UInt16) throws -> Int32 {
        let ls = socket(AF_INET, SOCK_STREAM, 0)
        if ls < 0 { throw NetError.sys("socket") }
        setOpt(ls, SOL_SOCKET, SO_REUSEADDR, 1)
        guard var addr = sockaddrIn(ip, port) else { throw NetError(description: "bad listen address") }
        let br = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(ls, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
        }
        if br != 0 { let e = errno; close(ls); throw NetError.sys("bind \(ip):\(port)", e) }
        if listen(ls, 512) != 0 { throw NetError.sys("listen") }
        return ls
    }

    private func acceptLoop(_ ls: Int32, _ handler: @escaping (Int32) -> Void) {
        while true {
            let c = accept(ls, nil, nil)
            if c < 0 { if errno == EINTR || errno == ECONNABORTED { continue }; Thread.sleep(forTimeInterval: 0.05); continue }
            setOpt(c, SOL_SOCKET, SO_NOSIGPIPE, 1)
            autoreleasepool {                                     // the accepting thread never ends
                let t = Thread { handler(c) }
                t.stackSize = 512 * 1024
                t.start()
            }
        }
    }

    /// Safety net against a descriptor leak of any kind: long before the count can break anything, leave
    /// cleanly and let launchd start a fresh copy (a pause of about ten seconds, once).
    private func checkDescriptors() {
        let n = openDescriptors()
        guard n > 3000 else { return }
        Log.w("\(n) descriptors are open, which should never happen — restarting the service to start clean")
        shutdown()
        exit(1)
    }

    /// Undo everything done to the system (pf rules). Called on SIGTERM / SIGINT.
    func shutdown() {
        capture?.shutdown()
    }

    func serve() throws {
        let ls = try listenSocket(cfg.listen, cfg.port)
        Log.i("propusk-engine \(engineVersion) on \(cfg.listen):\(cfg.port), \(openDescriptors()) descriptors, raw socket: \(inj.ok ? "ok" : "UNAVAILABLE (\(inj.error ?? "")) - run as root"), default strategy: \(defaultStrategy), \(cfg.all ? "all hosts" : "\(hostlist.domains.count) domains")")
        if let cap = capture {
            do {
                let tls = try listenSocket("127.0.0.1", cfg.capturePort)
                Thread.detachNewThread { self.acceptLoop(tls) { self.handleCaptured($0) } }
                cap.pf.disable()                                  // leftovers of a previous run
                cap.configure(hostlist.captureSections)
                cap.start()
            } catch {
                Log.w("capture: \(error)")
                capture = nil
            }
        }
        feeds?.start()
        if let sys = sys {
            let v = hostlist.version
            DispatchQueue.global().async { sys.apply(version: v) }
            // re-check every 2 minutes: new interfaces, settings reset by other apps
            Thread.detachNewThread {
                while true {
                    Thread.sleep(forTimeInterval: 120)
                    autoreleasepool {
                        self.hostlist.reload()
                        sys.apply(version: self.hostlist.version)
                    }
                    self.checkDescriptors()
                }
            }
        }
        acceptLoop(ls) { self.handle($0) }
    }
}
