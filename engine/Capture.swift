import Darwin
import Foundation

// Transparent capture for programs that ignore the system proxy (the macOS counterpart of what
// WinDivert gives zapret on Windows).
//
// pf cannot match packets by process, so capture works by destination: the engine watches the sockets of
// the listed programs, puts the addresses they talk to into a pf table, and pf redirects new connections
// to those addresses into the engine's transparent port. For each redirected connection the engine checks
// which process owns it and applies that program's strategy; everything else is passed through untouched.

// MARK: - processes and their sockets (libproc)

struct ProcSocket { let lport: UInt16; let rport: UInt16; let raddr: String; let established: Bool }

func processes(withPrefixes prefixes: [String]) -> [(pid: pid_t, name: String, prefix: String)] {
    guard !prefixes.isEmpty else { return [] }
    var pids = [pid_t](repeating: 0, count: 8192)
    let n = proc_listallpids(&pids, Int32(pids.count * MemoryLayout<pid_t>.size))
    var out = [(pid_t, String, String)]()
    var name = [CChar](repeating: 0, count: 256)
    for i in 0..<Int(max(0, n)) where pids[i] > 0 {
        guard proc_name(pids[i], &name, UInt32(name.count)) > 0 else { continue }
        let s = String(cString: name)
        // proc_name gives at most 32 characters, so compare against the truncated prefix too
        if let p = prefixes.first(where: { s.hasPrefix($0) || (s.count >= 31 && $0.hasPrefix(s)) }) {
            out.append((pids[i], s, p))
        }
    }
    return out
}

func tcpSockets(of pid: pid_t) -> [ProcSocket] {
    let size = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, nil, 0)
    guard size > 0 else { return [] }
    var fds = [proc_fdinfo](repeating: proc_fdinfo(), count: Int(size) / MemoryLayout<proc_fdinfo>.size + 8)
    let got = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, &fds, Int32(fds.count * MemoryLayout<proc_fdinfo>.size))
    var out = [ProcSocket]()
    for i in 0..<(Int(max(0, got)) / MemoryLayout<proc_fdinfo>.size) where fds[i].proc_fdtype == UInt32(PROX_FDTYPE_SOCKET) {
        var si = socket_fdinfo()
        let r = proc_pidfdinfo(pid, fds[i].proc_fd, PROC_PIDFDSOCKETINFO, &si, Int32(MemoryLayout<socket_fdinfo>.size))
        guard r == Int32(MemoryLayout<socket_fdinfo>.size), si.psi.soi_family == AF_INET,
              si.psi.soi_kind == Int32(SOCKINFO_TCP) else { continue }
        let ini = si.psi.soi_proto.pri_tcp.tcpsi_ini
        var a = ini.insi_faddr.ina_46.i46a_addr4
        var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
        inet_ntop(AF_INET, &a, &buf, socklen_t(buf.count))
        out.append(ProcSocket(lport: UInt16(truncatingIfNeeded: ini.insi_lport).bigEndian,
                              rport: UInt16(truncatingIfNeeded: ini.insi_fport).bigEndian,
                              raddr: String(cString: buf),
                              established: si.psi.soi_proto.pri_tcp.tcpsi_state == 4))   // TSI_S_ESTABLISHED
    }
    return out
}

/// Routable unicast IPv4 (not private, loopback, link-local, CGNAT, test or multicast ranges).
func isPublicIPv4(_ s: String) -> Bool {
    let p = s.split(separator: ".").compactMap { UInt8($0) }
    guard p.count == 4 else { return false }
    switch (p[0], p[1]) {
    case (0, _), (10, _), (127, _): return false
    case (100, 64...127): return false
    case (169, 254): return false
    case (172, 16...31): return false
    case (192, 168), (192, 0), (198, 18...19): return false
    case (224..., _): return false
    default: return true
    }
}

// MARK: - pf

final class PF {
    /// A child of "com.apple" is evaluated by the stock rules in /etc/pf.conf (anchor "com.apple/*"),
    /// so the system configuration file stays untouched.
    static let anchor = "com.apple/propusk"
    static let table = "propusk_cap"
    static let testIP = "192.0.2.1"            // TEST-NET-1, used only for the self-test

    let port: UInt16
    private var token: String?
    private var dev: Int32 = -1
    private(set) var loaded = false
    private let lock = NSLock()

    init(port: UInt16) { self.port = port }

    @discardableResult
    func pfctl(_ args: [String], input: String? = nil) -> (code: Int32, out: String) {
        runTool("/sbin/pfctl", args, input: input)
    }

    struct Stray: Hashable { let ip: String; let rport: UInt16; let lport: UInt16 }

    /// Load the whole ruleset in one go: the table with its addresses, the redirect, and a reset rule for
    /// every connection of a captured program that was made outside the capture (see Capture.poll).
    func apply(ips: [String], strays: [Stray]) -> String? {
        lock.lock(); defer { lock.unlock() }
        var rules = ips.isEmpty ? "table <\(PF.table)> persist\n"
                                : "table <\(PF.table)> persist { \(ips.sorted().joined(separator: ", ")) }\n"
        rules += "rdr pass on lo0 inet proto tcp from any to <\(PF.table)> port { 80, 443 } -> 127.0.0.1 port \(port)\n"
        for st in strays {
            // the program's next packet on this connection is answered with a TCP reset, so it reconnects
            rules += "block return out quick inet proto tcp from any port \(st.lport) to \(st.ip) port \(st.rport) user != root\n"
        }
        rules += "pass out quick route-to (lo0 127.0.0.1) inet proto tcp from any to <\(PF.table)> port { 80, 443 } user != root keep state\n"
        let r = pfctl(["-a", PF.anchor, "-f", "-"], input: rules)
        if r.code != 0 { return "pfctl rules: \(r.out.trimmingCharacters(in: .whitespacesAndNewlines))" }
        if token == nil {
            let e = pfctl(["-E"])
            if let line = e.out.components(separatedBy: "\n").first(where: { $0.hasPrefix("Token") }),
               let t = line.components(separatedBy: ":").last?.trimmingCharacters(in: .whitespaces) {
                token = t
            } else if e.code != 0 {
                return "pfctl -E: \(e.out.trimmingCharacters(in: .whitespacesAndNewlines))"
            }
        }
        if dev < 0 { dev = open("/dev/pf", O_RDWR) }
        loaded = true
        return nil
    }

    /// Remove our rules and release our "pf enabled" reference.
    func disable() {
        lock.lock(); defer { lock.unlock() }
        pfctl(["-a", PF.anchor, "-F", "all"])
        pfctl(["-a", PF.anchor, "-t", PF.table, "-T", "kill"])
        if let t = token { pfctl(["-X", t]); token = nil }
        loaded = false
    }

    /// Where a redirected connection was really going. `method` says how we found out.
    func originalDestination(peerIP: String, peerPort: UInt16, localIP: String, localPort: UInt16) -> (ip: String, port: UInt16, method: String)? {
        if dev >= 0 {
            // struct pfioc_natlook (xnu bsd/net/pfvar.h): 4 × pf_addr[16], 4 × xport[4], af, proto, variant, direction
            var nl = [UInt8](repeating: 0, count: 84)
            var s = in_addr(), d = in_addr()
            inet_pton(AF_INET, peerIP, &s); inet_pton(AF_INET, localIP, &d)
            withUnsafeBytes(of: s.s_addr) { nl.replaceSubrange(0..<4, with: $0) }
            withUnsafeBytes(of: d.s_addr) { nl.replaceSubrange(16..<20, with: $0) }
            nl[64] = UInt8(peerPort >> 8); nl[65] = UInt8(peerPort & 0xFF)
            nl[68] = UInt8(localPort >> 8); nl[69] = UInt8(localPort & 0xFF)
            nl[80] = UInt8(AF_INET); nl[81] = UInt8(IPPROTO_TCP)
            nl[83] = 2  // PF_OUT: look the state up from the redirected side
            let DIOCNATLOOK: UInt = 0xC054_4417  // _IOWR('D', 23, struct pfioc_natlook)
            if ioctl(dev, DIOCNATLOOK, &nl) == 0 {
                var a = in_addr()
                withUnsafeMutableBytes(of: &a.s_addr) { $0.copyBytes(from: nl[48..<52]) }
                var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                inet_ntop(AF_INET, &a, &buf, socklen_t(buf.count))
                let port = UInt16(nl[76]) << 8 | UInt16(nl[77])
                let ip = String(cString: buf)
                if port != 0 && ip != "0.0.0.0" { return (ip, port, "natlook") }
            }
        }
        // Fallback: read it from the state table, "... 127.0.0.1:1081 (1.2.3.4:443) <- 10.0.0.5:50000 ..."
        let states = pfctl(["-s", "state"]).out
        let me = "\(peerIP):\(peerPort)"
        for line in states.components(separatedBy: "\n") where line.contains(me) && line.contains("127.0.0.1:\(port)") {
            if let open = line.firstIndex(of: "("), let close = line.firstIndex(of: ")"), open < close {
                let inner = line[line.index(after: open)..<close].split(separator: ":")
                if inner.count == 2, let p = UInt16(inner[1]) { return (String(inner[0]), p, "states") }
            }
        }
        return nil
    }
}

// MARK: - capture manager

final class Capture {
    struct Learned { var section: String; var seen: Double; var host: String? }

    unowned let server: Server
    let pf: PF
    let statePath: String?
    private let lock = NSLock()
    private var sections = [Hostlist.Section]()
    private var learned = [String: Learned]()        // ip -> why it is in the table
    private var seenApps = Set<String>()
    private var running = [String: [String]]()       // app -> process names running now
    private(set) var active = false
    private(set) var error: String?
    private(set) var selfTest = "not run"
    private var selfTestHit = false
    private var testing = false
    private(set) var dirty = false
    var enabled = true
    private var capturedPorts = Set<UInt16>()         // source ports of connections that did come through pf
    private var suspects = [PF.Stray: Int]()          // direct connections of a captured program: when first seen
    private var strays = Set<PF.Stray>()              // …confirmed, being reset by pf
    private var resets = 0
    private var tick = 0
    /// Hosts outside the hostlist that a captured program talks to: sent as is until a connection dies the
    /// DPI way, then switched to the program's strategy (and back, if the strategy is what breaks them).
    /// `proven`: the strategy was answered there. Such a host stays with it — silence then means that the server is
    /// down or out of reach for a while, not that the strategy is wrong — and new hosts on the same address start
    /// with it too.
    struct AutoHost { var desync: Bool; var flips: Int; var seen: Double; var proven = false; var ip = "" }
    private var autoHosts = [String: AutoHost]()
    private var resolvedNames = ""                    // what resolveDomains was last asked to cover

    init(server: Server, port: UInt16, statePath: String?) {
        self.server = server
        pf = PF(port: port)
        self.statePath = statePath
        load()
    }

    // ---- persistence ----
    private func load() {
        guard let p = statePath, let d = FileManager.default.contents(atPath: p),
              let js = try? JSONSerialization.jsonObject(with: d) as? [String: Any] else { return }
        seenApps = Set(js["seen_apps"] as? [String] ?? [])
        let cutoff = Date().timeIntervalSince1970 - 30 * 86400
        for (h, v) in js["auto_hosts"] as? [String: [String: Any]] ?? [:] {
            guard let d = v["desync"] as? Bool, let t = v["seen"] as? Double, t > cutoff else { continue }
            autoHosts[h] = AutoHost(desync: d, flips: v["flips"] as? Int ?? 0, seen: t,
                                    proven: v["proven"] as? Bool ?? false, ip: v["ip"] as? String ?? "")
        }
        for (ip, v) in js["learned"] as? [String: [String: Any]] ?? [:] {
            guard let sec = v["section"] as? String, let t = v["seen"] as? Double, t > cutoff, isPublicIPv4(ip) else { continue }
            learned[ip] = Learned(section: sec, seen: t, host: v["host"] as? String)
        }
    }

    private func save() {
        guard let p = statePath else { return }
        lock.lock()
        let js: [String: Any] = [
            "seen_apps": Array(seenApps).sorted(),
            "auto_hosts": autoHosts.mapValues { ["desync": $0.desync, "flips": $0.flips, "seen": $0.seen, "proven": $0.proven, "ip": $0.ip] as [String: Any] },
            "learned": learned.mapValues { l -> [String: Any] in
                var d: [String: Any] = ["section": l.section, "seen": l.seen]
                if let h = l.host { d["host"] = h }
                return d
            },
        ]
        dirty = false
        lock.unlock()
        if let d = try? JSONSerialization.data(withJSONObject: js, options: [.sortedKeys]) {
            FileManager.default.createFile(atPath: p, contents: d, attributes: [.posixPermissions: 0o600])
        }
    }

    // ---- configuration ----
    func status() -> [String: Any] {
        lock.lock(); defer { lock.unlock() }
        return [
            "active": active,
            "error": error ?? "",
            "self_test": selfTest,
            "apps": sections.compactMap { $0.app },
            "running": running.filter { !$0.value.isEmpty }.keys.sorted(),
            "addresses": learned.count,
            "live": capturedPorts.count,
            "resets": resets,
        ]
    }

    func details() -> [String: Any] {
        lock.lock(); defer { lock.unlock() }
        var st: [String: Any] = ["active": active, "self_test": selfTest, "error": error ?? ""]
        st["auto_hosts"] = autoHosts.map { ["host": $0.key, "desync": $0.value.desync, "flips": $0.value.flips] as [String: Any] }
        st["learned"] = learned.map { ["ip": $0.key, "section": $0.value.section, "host": $0.value.host ?? "", "seen": Int($0.value.seen)] as [String: Any] }
        return st
    }

    /// Called on start and whenever the hostlist changes.
    func configure(_ secs: [Hostlist.Section]) {
        lock.lock()
        sections = secs
        let names = Set(secs.map { $0.name })
        let dropped = learned.filter { !names.contains($0.value.section) }.map { $0.key }
        for ip in dropped { learned[ip] = nil }
        let lookups = secs.flatMap { $0.resolve.isEmpty ? $0.domains : $0.resolve }.sorted().joined(separator: " ")
        let renamed = lookups != resolvedNames
        resolvedNames = lookups
        let was = active
        lock.unlock()
        evaluate()
        if !dropped.isEmpty { applyRules() }
        // names added while capture is already on (a list edit, a feed update) get their addresses now
        if was && renamed { DispatchQueue.global().async { self.resolveDomains() } }
    }

    /// Turn pf capture on or off depending on what the hostlist asks for and what is installed.
    private func evaluate() {
        lock.lock()
        let wanted = enabled && sections.contains { s in
            s.app == nil || seenApps.contains(s.app!) || !(running[s.app!] ?? []).isEmpty
        }
        let was = active
        lock.unlock()
        if wanted && !was {
            lock.lock(); active = true; let n = learned.count; lock.unlock()
            guard applyRules() else {
                lock.lock(); active = false; lock.unlock()
                return
            }
            Log.i("capture: on, \(n) known addresses, apps: \(sections.compactMap { $0.app }.joined(separator: ", "))")
            DispatchQueue.global().async {
                // Right after boot the network may not be up yet: the test connection cannot even leave, and
                // that is not a broken capture. Try a few times before saying so.
                for (n, pause) in [0.0, 5, 15, 30].enumerated() {
                    Thread.sleep(forTimeInterval: pause)
                    if self.runSelfTest(final: n == 3) { break }
                }
                // a table that misses addresses lets the very connection through that it exists to catch
                var wait = 15.0
                while !self.resolveDomains() && wait < 600 {
                    Thread.sleep(forTimeInterval: wait)
                    wait *= 2
                }
            }
        } else if !wanted && was {
            pf.disable()
            lock.lock(); active = false; suspects.removeAll(); strays.removeAll(); lock.unlock()
            Log.i("capture: off")
        }
    }

    /// Push the current table and reset rules to pf.
    @discardableResult
    private func applyRules() -> Bool {
        lock.lock()
        guard active else { lock.unlock(); return false }
        var ips = Array(learned.keys)
        if testing { ips.append(PF.testIP) }
        let st = Array(strays)
        lock.unlock()
        let e = pf.apply(ips: ips, strays: st)
        lock.lock(); error = e; lock.unlock()
        if let e = e { Log.w("capture: \(e)") }
        return e == nil
    }

    // ---- hosts outside the hostlist ----
    func autoDesync(_ host: String, ip: String) -> Bool {
        lock.lock(); defer { lock.unlock() }
        if let h = autoHosts[host] { return h.desync }
        return autoHosts.values.contains { $0.proven && $0.ip == ip }
    }

    /// The program's strategy was answered on `host`.
    func autoWorked(_ host: String, ip: String) {
        lock.lock(); defer { lock.unlock() }
        var h = autoHosts[host] ?? AutoHost(desync: true, flips: 0, seen: 0)
        let now = Date().timeIntervalSince1970
        if h.desync && h.proven && h.ip == ip && now - h.seen < 86400 { return }
        h.desync = true; h.proven = true; h.ip = ip; h.seen = now
        autoHosts[host] = h
        dirty = true
    }

    /// A connection to `host` died the way the DPI kills them (`how`: noreply / stall) while it was sent
    /// `withDesync` or not: switch the host to the other mode. After three switches the host is left alone.
    func autoFailed(_ host: String, withDesync: Bool, how: String, bytes: Int) {
        lock.lock()
        var h = autoHosts[host] ?? AutoHost(desync: false, flips: 0, seen: 0)
        h.seen = Date().timeIntervalSince1970
        let before = h.desync
        if h.flips < 3 && h.desync == withDesync && !(h.proven && how == "noreply") {
            h.desync = !withDesync
            h.flips += 1
        }
        autoHosts[host] = h
        dirty = true
        lock.unlock()
        if h.desync != before {
            Log.i("capture: \(host) \(how == "stall" ? "stalled after \(bytes) bytes" : "did not answer") \(withDesync ? "with" : "without") the strategy — next connections go \(h.desync ? "with" : "without") it")
        }
    }

    // ---- connections that came through pf ----
    func began(port: UInt16) { lock.lock(); capturedPorts.insert(port); lock.unlock() }
    func ended(port: UInt16) { lock.lock(); capturedPorts.remove(port); lock.unlock() }

    func setEnabled(_ on: Bool) {
        lock.lock(); enabled = on; lock.unlock()
        evaluate()
    }

    func shutdown() {
        if active { pf.disable() }
        if dirty { save() }
    }

    // ---- learning ----
    func learn(ip: String, section: String, host: String?, why: String) {
        guard isPublicIPv4(ip) else { return }
        lock.lock()
        let isNew = learned[ip] == nil
        var l = learned[ip] ?? Learned(section: section, seen: 0, host: host)
        l.seen = Date().timeIntervalSince1970
        if let h = host { l.host = h }
        learned[ip] = l
        dirty = true
        let on = active
        lock.unlock()
        if isNew {
            Log.i("capture: +\(ip) [\(section)] \(why)")
            if on { applyRules() }
        }
    }

    /// Look at what the listed programs are connected to right now.
    private func poll() {
        lock.lock()
        let secs = sections.filter { $0.app != nil }
        lock.unlock()
        guard !secs.isEmpty else { return }
        let procs = processes(withPrefixes: secs.map { $0.app! })
        var now = [String: [String]]()
        for p in procs { now[p.prefix, default: []].append(p.name) }
        lock.lock()
        let newlySeen = now.keys.filter { !seenApps.contains($0) }
        for a in newlySeen { seenApps.insert(a); dirty = true }
        running = now
        lock.unlock()
        if !newlySeen.isEmpty {
            Log.i("capture: found \(newlySeen.joined(separator: ", "))")
            evaluate()
        }
        // A connection the program made while its address was not in the table yet (first contact, or the
        // service was restarting) goes around the capture and would stall later. Once such a connection
        // has been seen for a second, pf is told to reset it; the program reconnects and is captured.
        var present = Set<PF.Stray>()
        var changed = false
        for p in procs {
            guard let sec = secs.first(where: { $0.app == p.prefix }) else { continue }
            for s in tcpSockets(of: p.pid) where (s.rport == 443 || s.rport == 80) && isPublicIPv4(s.raddr) {
                lock.lock(); let known = learned[s.raddr] != nil; lock.unlock()
                if !known { learn(ip: s.raddr, section: sec.name, host: nil, why: "from \(p.name)") }
                let key = PF.Stray(ip: s.raddr, rport: s.rport, lport: s.lport)
                present.insert(key)
                lock.lock()
                if active && s.established && !capturedPorts.contains(s.lport) && !strays.contains(key) {
                    let first = suspects[key] ?? tick
                    suspects[key] = first
                    if tick - first >= 2 {
                        suspects[key] = nil
                        strays.insert(key)
                        resets += 1
                        changed = true
                        Log.i("capture: resetting a direct connection of \(p.name) to \(s.raddr):\(s.rport) so that it reconnects through the capture")
                    }
                } else {
                    suspects[key] = nil
                }
                lock.unlock()
            }
        }
        lock.lock()
        let gone = strays.subtracting(present)
        if !gone.isEmpty { strays.subtract(gone); changed = true }
        suspects = suspects.filter { present.contains($0.key) }
        lock.unlock()
        if changed { applyRules() }
    }

    /// Addresses of the sections' own domains go into the table up front, so that even the first
    /// connection of a freshly started program is captured. Returns false if some name did not resolve
    /// (no network yet, right after boot): the caller tries again soon.
    @discardableResult
    private func resolveDomains(feedsToo: Bool = true) -> Bool {
        lock.lock(); let secs = sections; let on = active; lock.unlock()
        guard on else { return true }
        var ok = true
        for sec in secs where feedsToo || sec.feed == nil {
            // feed sections name what to look up themselves (one wildcard name per relay domain)
            for name in (sec.resolve.isEmpty ? sec.domains : sec.resolve) {
                let ips = server.resolver.resolve(name, allowSystem: false)
                if ips.isEmpty { ok = false }
                for ip in ips { learn(ip: ip, section: sec.name, host: name, why: "address of \(name)") }
            }
        }
        return ok
    }

    /// Which capture section owns the process behind a redirected connection (by its local port).
    func section(forClientPort port: UInt16) -> (Hostlist.Section, String)? {
        lock.lock(); let secs = sections.filter { $0.app != nil }; lock.unlock()
        guard !secs.isEmpty else { return nil }
        for p in processes(withPrefixes: secs.map { $0.app! }) {
            if tcpSockets(of: p.pid).contains(where: { $0.lport == port }),
               let sec = secs.first(where: { $0.app == p.prefix }) {
                return (sec, p.name)
            }
        }
        return nil
    }

    // ---- self-test ----
    /// A connection made as another user to a test address must arrive at the transparent port.
    /// Says whether it did; only a `final` failure is reported as one (the menu warns about "FAILED").
    @discardableResult
    private func runSelfTest(final: Bool = true) -> Bool {
        lock.lock()
        if !active || testing { lock.unlock(); return false }
        selfTestHit = false; testing = true
        lock.unlock()
        applyRules()
        runTool("/usr/bin/sudo", ["-n", "-u", "nobody", "/usr/bin/nc", "-z", "-G", "2", "-w", "2", PF.testIP, "443"])
        Thread.sleep(forTimeInterval: 0.3)
        lock.lock()
        testing = false
        let ok = selfTestHit
        if !ok && final { selfTest = "FAILED" }
        lock.unlock()
        applyRules()
        if ok {
            Log.i("capture: self-test passed (\(selfTest))")
        } else if !final {
            Log.i("capture: self-test did not pass yet, trying again")
        } else {
            let rules = pf.pfctl(["-s", "rules"]).out.contains("com.apple/*")
            let info = pf.pfctl(["-s", "info"]).out.components(separatedBy: "\n").first ?? ""
            Log.w("capture: self-test FAILED — redirected connections do not reach the engine. pf: \(info); stock com.apple anchors present: \(rules)")
        }
        return ok
    }

    func noteSelfTest(method: String) {
        lock.lock(); selfTestHit = true; selfTest = "ok, \(method)"; lock.unlock()
    }

    // ---- background work ----
    func start() {
        Thread.detachNewThread { [unowned self] in
            while true {
                autoreleasepool {                                            // this thread never ends: drain per round
                    self.poll()
                    self.tick += 1
                    let tick = self.tick
                    if tick % 10 == 0 { self.server.hostlist.reload() }      // every 5 s: list edits apply to captured traffic too
                    if tick % 20 == 0 && self.dirty { self.save() }          // every 10 s
                    if tick % 600 == 0 { self.resolveDomains(feedsToo: tick % 3600 == 0) }   // every 5 min; feeds every 30
                    // a failed self-test is looked at again: the cause may have passed (no network at boot)
                    if tick % 600 == 300, self.selfTest == "FAILED" { DispatchQueue.global().async { self.runSelfTest() } }
                }
                Thread.sleep(forTimeInterval: 0.5)
            }
        }
    }
}
