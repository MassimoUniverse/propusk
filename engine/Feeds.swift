import Foundation

// Built-in, self-updating host lists for hostlist sections marked `feed=<name>`.
//
// tgwsproxy — the Cloudflare relay domains of TG WS Proxy (github.com/Flowseal/tg-ws-proxy, MIT).
//   On every start that program tries its Cloudflare fallback over TLS once. The provider's DPI reacts to
//   the ClientHello of such a relay domain by clamping down on the whole line for five minutes: every
//   connection that carries a fake packet is killed and the address it went to is blocked for a while, so
//   the bypass looks dead right after login. Sent through `hold`, that ClientHello never leaves the Mac;
//   TG WS Proxy times out after 3 s, exactly as it does today, and falls back to plain WebSocket on
//   port 80, which does not trip anything.
//   The list is the one TG WS Proxy itself uses (same file, same light encoding), so it follows upstream.

final class Feeds {
    private let hostlist: Hostlist
    private let statePath: String?
    private let session: URLSession
    private let lock = NSLock()
    /// feed -> domain -> when it was last seen in the upstream list (bundled ones never expire)
    private var seen = [String: [String: Double]]()
    private var fetched = [String: Double]()          // feed -> time of the last good download
    private var started = false

    static let tgwsURL = "https://raw.githubusercontent.com/Flowseal/tg-ws-proxy/main/.github/cfproxy-domains.txt"
    /// Upstream's default pool, in upstream's own encoding (proxy/config.py, _CFPROXY_ENC).
    static let tgwsBundled = [
        "virkgj.com", "vmmzovy.com", "mkuosckvso.com", "zaewayzmplad.com", "twdmbzcm.com", "awzwsldi.com",
        "clngqrflngqin.com", "tjacxbqtj.com", "bxaxtxmrw.com", "dmohrsgmohcrwb.com", "vwbmtmoi.com",
        "khgrre.com", "ulihssf.com", "tmhqsdqmfpmk.com", "xwuwoqbm.com", "orgcnunpj.com", "zhkuldz.com",
        "zypoljnslxa.com", "efabnxaowuzs.com", "zaftuzsftqdq.com",
    ]

    /// Upstream's `_dd`: names ending in ".com" are Caesar-shifted by the number of letters in them and
    /// really live under ".co.uk"; anything else is taken literally.
    static func tgwsDecode(_ raw: String) -> String? {
        let s = raw.trimmingCharacters(in: .whitespaces).lowercased()
        var out = s
        if s.hasSuffix(".com") {
            let p = String(s.dropLast(4))
            let n = p.unicodeScalars.filter { $0.value >= 97 && $0.value <= 122 }.count
            var dec = ""
            for u in p.unicodeScalars {
                if u.value >= 97 && u.value <= 122 {
                    dec.unicodeScalars.append(UnicodeScalar(UInt8((Int(u.value) - 97 - n % 26 + 26) % 26 + 97)))
                } else {
                    dec.unicodeScalars.append(u)
                }
            }
            out = dec + ".co.uk"
        }
        return validDomain(out) ? out : nil
    }

    static func validDomain(_ d: String) -> Bool {
        guard d.count >= 4, d.count <= 100 else { return false }
        let labels = d.split(separator: ".", omittingEmptySubsequences: false)
        guard labels.count >= 2, let tld = labels.last, tld.count >= 2, tld.contains(where: { $0.isLetter }) else { return false }
        for l in labels {
            guard !l.isEmpty, l.count <= 63, l.first != "-", l.last != "-" else { return false }
            guard l.unicodeScalars.allSatisfy({ ($0.value >= 97 && $0.value <= 122) || ($0.value >= 48 && $0.value <= 57) || $0 == "-" }) else { return false }
        }
        return true
    }

    init(hostlist: Hostlist, statePath: String?) {
        self.hostlist = hostlist
        self.statePath = statePath
        let c = URLSessionConfiguration.ephemeral
        c.connectionProxyDictionary = [
            kCFNetworkProxiesHTTPEnable as String: false,
            kCFNetworkProxiesHTTPSEnable as String: false,
            kCFNetworkProxiesProxyAutoConfigEnable as String: false,
            kCFNetworkProxiesSOCKSEnable as String: false,
        ]
        c.timeoutIntervalForRequest = 10
        c.requestCachePolicy = .reloadIgnoringLocalCacheData
        session = URLSession(configuration: c)
        if let p = statePath, let d = FileManager.default.contents(atPath: p),
           let js = try? JSONSerialization.jsonObject(with: d) as? [String: Any] {
            let cutoff = Date().timeIntervalSince1970 - 30 * 86400
            for (feed, v) in js["seen"] as? [String: [String: Double]] ?? [:] {
                seen[feed] = v.filter { $0.value > cutoff && Feeds.validDomain($0.key) }
            }
            fetched = js["fetched"] as? [String: Double] ?? [:]
        }
        hostlist.feedProvider = { [weak self] name in self?.provide(name) }
    }

    private func bundled(_ feed: String) -> [String] {
        feed == "tgwsproxy" ? Feeds.tgwsBundled.compactMap(Feeds.tgwsDecode) : []
    }

    private func provide(_ feed: String) -> (domains: [String], resolve: [String])? {
        guard feed == "tgwsproxy" else { return nil }
        lock.lock()
        let all = Set(bundled(feed)).union(seen[feed]?.keys.map { $0 } ?? []).sorted()
        lock.unlock()
        // every name under a relay domain is one wildcard record, so one lookup per domain covers them all
        return (all, all.map { "kws2." + $0 })
    }

    private func save() {
        guard let p = statePath else { return }
        lock.lock()
        let js: [String: Any] = ["seen": seen, "fetched": fetched]
        lock.unlock()
        if let d = try? JSONSerialization.data(withJSONObject: js, options: [.sortedKeys]) {
            FileManager.default.createFile(atPath: p, contents: d, attributes: [.posixPermissions: 0o600])
        }
    }

    /// Download the upstream list. Returns false if it could not be fetched or looks wrong.
    private func refresh(_ feed: String) -> Bool {
        guard feed == "tgwsproxy", let url = URL(string: Feeds.tgwsURL) else { return false }
        let sem = DispatchSemaphore(value: 0)
        var text: String? = nil
        var req = URLRequest(url: url, timeoutInterval: 10)
        req.setValue("propusk", forHTTPHeaderField: "User-Agent")
        session.dataTask(with: req) { d, r, _ in
            if (r as? HTTPURLResponse)?.statusCode == 200, let d = d, d.count < 65536 {
                text = String(data: d, encoding: .utf8)
            }
            sem.signal()
        }.resume()
        _ = sem.wait(timeout: .now() + 12)
        guard let t = text else { return false }
        let got = t.components(separatedBy: .newlines)
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty && !$0.hasPrefix("#") }
            .compactMap(Feeds.tgwsDecode)
        guard got.count >= 3, got.count <= 300 else { return false }
        let now = Date().timeIntervalSince1970
        lock.lock()
        let before = Set(seen[feed]?.keys.map { $0 } ?? []).union(bundled(feed))
        var m = seen[feed] ?? [:]
        for d in got { m[d] = now }
        m = m.filter { $0.value > now - 30 * 86400 }
        seen[feed] = m
        fetched[feed] = now
        let after = Set(m.keys).union(bundled(feed))
        lock.unlock()
        save()
        if after != before {
            Log.i("feed \(feed): \(after.count) hosts (\(after.subtracting(before).count) new)")
            hostlist.reload(force: true)
        }
        return true
    }

    /// Keep the feeds the hostlist asks for fresh: now, and then twice a day; failures are retried sooner.
    func start() {
        lock.lock(); let was = started; started = true; lock.unlock()
        if was { return }
        Thread.detachNewThread { [unowned self] in
            var failures = 0
            while true {
                var ok = true
                autoreleasepool {
                    let wanted = Set(self.hostlist.feedNames)
                    let now = Date().timeIntervalSince1970
                    for f in wanted {
                        self.lock.lock(); let last = self.fetched[f] ?? 0; self.lock.unlock()
                        if now - last > 12 * 3600 { ok = self.refresh(f) && ok }
                    }
                }
                failures = ok ? 0 : failures + 1
                Thread.sleep(forTimeInterval: ok ? 1800 : min(1800, 30 * Double(1 << min(failures, 6))))
            }
        }
    }
}
