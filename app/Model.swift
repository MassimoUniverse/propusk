import AppKit
import Foundation
import ServiceManagement

let appDir = "/Library/Application Support/Propusk"
let hostlistPath = appDir + "/hostlist.txt"
let logPath = "/Library/Logs/Propusk.log"
let daemonPlist = "/Library/LaunchDaemons/local.propusk.plist"
let proxyBase = "http://127.0.0.1:1080"

/// Version of the menu app. The service has its own version (engineVersion) and is reinstalled only
/// when that one changes.
let appVersion = "1.6.3"

/// Ways of getting through tried by «Подобрать настройки», most dependable first. The list is kept short on
/// purpose: every attempt that the provider's filter sees through can make it block the address for a while.
let candidateStrategies = [
    "fake_badseq_md5_splitkw_tlsreckw",
    "fake_badseq_md5_blob4pda_splitkw_tlsreckw",
    "seqovl568_blob4pda_splitkw_tlsreckw",      // zapret 2.0: fake start of stream for a whitelisted site
    "fake_badseq_md5_blob4pda",
    "fake_badseq_md5",
    "seqovl568_blob4pda",
    "fake_md5_splitkw_tlsreckw",
    "fake_badseq_splitkw_tlsreckw",
    "fake_badsum_splitkw_tlsreckw",
    "fake_badseq_md5_blobsferum",
    "seqovl652_blobgoogle_split2",
    "splitkw_tlsreckw",
    "fake_ttl4_splitkw_tlsreckw",
    "fake_ttl6_splitkw_tlsreckw",
]

/// An ordinary site nobody blocks, fetched through the service without any tricks: tells "the internet is
/// down" from "the bypass is being blocked".
let controlURL = "https://www.apple.com/library/test/success.html"

/// rr4---sn-xxxx.googlevideo.com — a YouTube video cache. The site opening says nothing about these.
func isVideoNode(_ host: String) -> Bool {
    host.range(of: #"^rr[0-9]+---sn-[a-z0-9-]+\.googlevideo\.com$"#, options: .regularExpression) != nil
}

// MARK: - data from the service

struct EngineStatus: Decodable {
    let version: String
    let uptime: Int
    let raw_socket: Bool
    let strategy: String
    let enabled: Bool
    let manages_proxy: Bool
    let connections: Int
    let active: Int
    let desync: Int
    let errors: Int
    let domains: Int
    let capture: CaptureStatus?
    /// Seconds left of the provider's "strict mode" as the service sees it (1.5+), 0 when all is calm.
    let strict_left: Int?
    let held: Int?
}

/// Transparent capture of programs that ignore the system proxy (hostlist groups with app=).
struct CaptureStatus: Decodable {
    let active: Bool
    let error: String
    let self_test: String
    let apps: [String]
    let running: [String]
    let addresses: Int
    let live: Int?
}

/// A site (or a program's server) that recently went through Propusk.
struct RecentItem: Identifiable {
    let host: String
    let when: Date
    let ok: Bool
    let app: String?
    var id: String { host }
}

// MARK: - site list

/// Split a hostlist line on blanks, keeping "quoted parts" together (same rule as the service).
func hostlistTokens(_ line: String, keepQuotes: Bool = false) -> [String] {
    var out = [String](), cur = "", quoted = false, has = false
    for ch in line {
        if ch == "\"" { quoted.toggle(); has = true; if keepQuotes { cur.append(ch) }; continue }
        if (ch == " " || ch == "\t") && !quoted {
            if has { out.append(cur); cur = ""; has = false }
            continue
        }
        cur.append(ch); has = true
    }
    if has { out.append(cur) }
    return out
}

struct SiteGroup: Identifiable {
    struct Domain: Identifiable { let name: String; let line: Int; var id: String { name } }
    let id: String          // section name in the file
    var strategy = ""
    var tests = [String]()
    var line = 0            // header line index in the file
    var tunnel = false      // via= upstream proxy: nothing to pick
    var app: String? = nil  // program captured transparently
    var service = false     // a helper group (hold / feed=): nothing to show, check or pick
    var domains = [Domain]()

    static let customID = "my"
    var isCustom: Bool { id == SiteGroup.customID }

    var title: String {
        switch id {
        case "youtube": return "YouTube"
        case "blocked": return "Discord, X, rutracker"
        case "meta": return "Instagram, Facebook, WhatsApp"
        case "linken": return "Linken Sphere"
        case "dolphin": return "Dolphin Anty"
        case SiteGroup.customID: return "Мои сайты"
        default: return id
        }
    }

    var symbol: String {
        switch id {
        case "youtube": return "play.rectangle.fill"
        case "blocked": return "bubble.left.and.bubble.right.fill"
        case "meta": return "camera.fill"
        case SiteGroup.customID: return "star.fill"
        default: return app != nil ? "macwindow" : "globe"
        }
    }

    /// What a check opens for this group: the header's test= addresses, or the first few sites.
    var probes: [String] { tests.isEmpty ? domains.prefix(4).map { "https://\($0.name)/" } : tests }
}

struct ProbeResult: Identifiable {
    let url: String
    let ok: Bool
    var id: String { url }
    var host: String { URL(string: url)?.host ?? url }
    /// How the address is named in the menu.
    var label: String { isVideoNode(host) ? "видеосервер YouTube" : host }
}

enum CheckState {
    case unknown
    case running
    case done([ProbeResult])

    var results: [ProbeResult] { if case let .done(r) = self { return r }; return [] }
    var failed: [ProbeResult] { results.filter { !$0.ok } }
    var isRunning: Bool { if case .running = self { return true }; return false }
}

/// "example.com" out of whatever the user typed or pasted (a full link, with www, with a path…).
func normalizedHost(_ input: String) -> String? {
    var t = input.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    if let r = t.range(of: "://") { t = String(t[r.upperBound...]) }
    t = t.split(whereSeparator: { "/?#".contains($0) }).first.map(String.init) ?? ""
    if let at = t.lastIndex(of: "@") { t = String(t[t.index(after: at)...]) }
    if let c = t.firstIndex(of: ":") { t = String(t[..<c]) }
    while t.hasPrefix("*") || t.hasPrefix(".") { t.removeFirst() }
    while t.hasSuffix(".") { t.removeLast() }
    if t.hasPrefix("www.") { t.removeFirst(4) }
    let labels = t.split(separator: ".", omittingEmptySubsequences: false)
    guard labels.count >= 2, t.count <= 253,
          t.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "." || $0 == "-") }),
          labels.allSatisfy({ !$0.isEmpty && $0.count <= 63 }),
          labels.last!.contains(where: { $0.isLetter }) else { return nil }
    return t
}

// MARK: - helpers

@discardableResult
func runProcess(_ path: String, _ args: [String]) async -> (Int32, String) {
    await withCheckedContinuation { cont in
        DispatchQueue.global().async {
            let p = Process()
            p.executableURL = URL(fileURLWithPath: path)
            p.arguments = args
            let out = Pipe()
            p.standardOutput = out
            p.standardError = out
            do { try p.run() } catch { cont.resume(returning: (-1, "\(error)")); return }
            let d = out.fileHandleForReading.readDataToEndOfFile()
            p.waitUntilExit()
            cont.resume(returning: (p.terminationStatus, String(decoding: d, as: UTF8.self)))
        }
    }
}

func shellQuote(_ s: String) -> String { "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'" }

/// Runs a bundled script as root through the standard macOS password dialog.
func runAsAdmin(_ script: String, _ args: [String], prompt: String) async -> (Bool, String) {
    let cmd = (["/bin/bash", script] + args).map(shellQuote).joined(separator: " ")
    let esc = { (s: String) in s.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"") }
    let apple = "do shell script \"\(esc(cmd))\" with administrator privileges with prompt \"\(esc(prompt))\""
    let (code, out) = await runProcess("/usr/bin/osascript", ["-e", apple])
    return (code == 0, out.trimmingCharacters(in: .whitespacesAndNewlines))
}

/// One HTTPS request through the local proxy. strategy != nil forces it via the SOCKS user name.
/// Success = the response finished, or its first 40 KB arrived. Throttled connections freeze at about
/// 16 KB, so 40 KB proves the site really loads without downloading whole pages on every check.
func probe(_ url: String, strategy: String?, timeout: Int) async -> Bool {
    let proxy = strategy.map { "socks5h://\($0):x@127.0.0.1:1080" } ?? proxyBase
    return await withCheckedContinuation { cont in
        DispatchQueue.global().async {
            let p = Process()
            p.executableURL = URL(fileURLWithPath: "/usr/bin/curl")
            p.arguments = ["-s", "-o", "-", "-m", String(timeout), "--proxy-header", "X-Propusk-Probe: 1", "-x", proxy, url]
            let out = Pipe()
            p.standardOutput = out
            p.standardError = FileHandle.nullDevice
            do { try p.run() } catch { cont.resume(returning: false); return }
            var got = 0
            while got < 40_000 {
                let d = out.fileHandleForReading.availableData
                if d.isEmpty { break }
                got += d.count
            }
            if got >= 40_000 {
                p.terminate()
                p.waitUntilExit()
                cont.resume(returning: true)
            } else {
                p.waitUntilExit()
                cont.resume(returning: p.terminationStatus == 0)
            }
        }
    }
}

// MARK: - model

@MainActor
final class Model: ObservableObject {
    enum Stage { case loading, notInstalled, notResponding, off, on }

    @Published var status: EngineStatus?
    @Published var statusLoaded = false
    @Published var installed = FileManager.default.fileExists(atPath: daemonPlist)
    @Published var busy: String?                 // long action in progress, shown with a spinner
    @Published var message: String?
    @Published var messageIsError = false
    @Published var groups: [SiteGroup] = []
    @Published var checks: [String: CheckState] = [:]
    @Published var checking = false
    @Published var lastCheck: Date?
    /// Everything failing at once is not a settings problem.
    enum Outage { case none, offline, providerBlock }
    @Published var outage: Outage = .none
    private var helperGroups = Set<String>()
    private var helperLooked = Date.distantPast
    /// The service sees the provider's five-minute "strict mode" and has switched to its fallback.
    var strict: Bool { stage == .on && (status?.strict_left ?? 0) > 0 }
    /// Nothing unusual on the provider's side: failures, if any, are worth acting on.
    var calm: Bool { outage == .none && !strict }
    @Published var picking = false
    private var pickTask: Task<Void, Never>?
    private var autoChecks = 0
    @Published var recent: [RecentItem] = []
    @Published var launchAtLogin = SMAppService.mainApp.status == .enabled
    @Published var bundledVersion = ""

    let bundledEngine = Bundle.main.resourcePath.map { $0 + "/propusk-engine" } ?? ""
    let isPreview: Bool
    private var timer: Timer?
    private var popoverVisible = false
    private let session: URLSession = {
        let c = URLSessionConfiguration.ephemeral
        c.connectionProxyDictionary = [kCFNetworkProxiesHTTPEnable as String: false,
                                       kCFNetworkProxiesProxyAutoConfigEnable as String: false]
        c.timeoutIntervalForRequest = 2
        return URLSession(configuration: c)
    }()

    init() {
        isPreview = false
        Task {
            let (code, v) = await runProcess(bundledEngine, ["--version"])
            if code == 0 { bundledVersion = v.trimmingCharacters(in: .whitespacesAndNewlines) }
        }
        loadGroups()
        refresh()
        timer = Timer.scheduledTimer(withTimeInterval: 4, repeats: true) { [weak self] _ in
            Task { @MainActor in
                guard let self = self else { return }
                self.refresh()
                if self.popoverVisible { self.loadRecent() }
            }
        }
    }

    // ---- derived state ----
    var stage: Stage {
        if let s = status { return s.enabled ? .on : .off }
        if !statusLoaded { return .loading }
        return installed ? .notResponding : .notInstalled
    }
    var needsUpdate: Bool {
        guard let s = status, !bundledVersion.isEmpty else { return false }
        return s.version != bundledVersion
    }
    var iconName: String {
        switch stage {
        case .on: return failingGroups.isEmpty && calm ? "checkmark.shield.fill" : "exclamationmark.shield.fill"
        case .off: return "shield.slash"
        case .notResponding: return "exclamationmark.shield"
        case .notInstalled, .loading: return "shield"
        }
    }
    /// Site groups (not programs) and program groups, as shown in two sections.
    var siteGroups: [SiteGroup] { groups.filter { $0.app == nil } }
    var appGroups: [SiteGroup] { groups.filter { $0.app != nil } }
    var failingGroups: [SiteGroup] { groups.filter { !(checks[$0.id]?.failed.isEmpty ?? true) } }
    var checkedAll: Bool { !groups.isEmpty && groups.allSatisfy { !(checks[$0.id]?.results.isEmpty ?? true) } }

    // ---- talking to the service ----
    func refresh() {
        guard !isPreview else { return }
        installed = FileManager.default.fileExists(atPath: daemonPlist)
        var req = URLRequest(url: URL(string: proxyBase + "/status")!)
        req.timeoutInterval = 2
        session.dataTask(with: req) { d, _, _ in
            let s = d.flatMap { try? JSONDecoder().decode(EngineStatus.self, from: $0) }
            Task { @MainActor in
                self.status = s
                self.statusLoaded = true
                self.ensureHelperGroups()
                self.autostartOnce()
            }
        }.resume()
    }

    private func api(_ path: String, method: String = "POST") async -> Data? {
        var req = URLRequest(url: URL(string: proxyBase + path)!)
        req.httpMethod = method
        req.setValue("1", forHTTPHeaderField: "X-Propusk")
        req.timeoutInterval = 30
        guard let (d, r) = try? await session.data(for: req), (r as? HTTPURLResponse)?.statusCode == 200 else { return nil }
        return d
    }

    func loadRecent() {
        guard !isPreview, status != nil else { return }
        Task {
            guard let d = await api("/api/recent", method: "GET"),
                  let rows = try? JSONSerialization.jsonObject(with: d) as? [[String: Any]] else { return }
            // the newest video cache YouTube has sent this Mac to becomes part of the YouTube check
            if let node = rows.reversed().first(where: { isVideoNode($0["host"] as? String ?? "") && ($0["down"] as? Int ?? 0) > 200_000 })
                ?? rows.reversed().first(where: { isVideoNode($0["host"] as? String ?? "") && ($0["down"] as? Int ?? 0) > 0 }),
               let h = node["host"] as? String {
                UserDefaults.standard.set(h, forKey: "videoNode")
            }
            var seen = Set<String>(), out = [RecentItem]()
            for r in rows.reversed() {
                guard let host = r["host"] as? String, !host.isEmpty, r["strategy"] as? String != "none" || r["app"] != nil else { continue }
                // The program itself dropped the request before an answer could come (it asks several servers at
                // once and keeps the fastest): says nothing about the site.
                if r["down"] as? Int == 0, r["error"] == nil, r["ms"] as? Int ?? 0 < 2000 { continue }
                guard seen.insert(host).inserted else { continue }
                // opened = the server answered; a connection the browser dropped half-way still counts
                let err = r["error"] as? String ?? ""
                let ok = (r["down"] as? Int ?? 0) > 0 && err != "stall" && err != "noreply"
                out.append(RecentItem(host: host, when: Date(timeIntervalSince1970: Double(r["t"] as? Int ?? 0)),
                                      ok: ok, app: r["app"] as? String))
                if out.count == 5 { break }
            }
            recent = out
        }
    }

    /// The menu was opened: bring everything up to date, and re-check the sites if the last check is old.
    func popoverOpened() {
        popoverVisible = true
        if !isPreview { launchAtLogin = SMAppService.mainApp.status == .enabled }   // may have changed in System Settings
        guard !isPreview else { return }
        refresh()
        loadGroups()
        loadRecent()
        if stage == .on, busy == nil, !checking, lastCheck.map({ Date().timeIntervalSince($0) > 180 }) ?? true {
            checkAll()
        }
    }

    func popoverClosed() { popoverVisible = false }

    private func say(_ text: String?, error: Bool = false) {
        message = text
        messageIsError = error
    }

    // ---- service ----
    func install() {
        guard let res = Bundle.main.resourcePath else { return }
        busy = needsUpdate ? "Обновляю службу…" : "Устанавливаю службу…"
        say(nil)
        Task {
            let (ok, out) = await runAsAdmin(res + "/install.sh", [res, NSUserName()],
                                             prompt: "Пропуск: нужен пароль администратора, чтобы установить службу обхода блокировок.")
            busy = nil
            if ok {
                say("Служба установлена. Перезапустите браузер, чтобы он подхватил настройки.")
                loadGroups()
                refresh()
                try? await Task.sleep(nanoseconds: 1_500_000_000)
                refresh()
                checkAll()
            } else if !out.contains("-128") {       // -128: the user pressed Cancel
                say("Не получилось установить службу. \(out.suffix(160))", error: true)
            }
            refresh()
        }
    }

    func uninstall() {
        guard let res = Bundle.main.resourcePath else { return }
        busy = "Удаляю службу…"
        Task {
            let (ok, out) = await runAsAdmin(res + "/uninstall.sh", [],
                                             prompt: "Пропуск: нужен пароль администратора, чтобы удалить службу.")
            busy = nil
            if ok {
                say("Служба удалена, настройки системы возвращены.")
                checks = [:]
                recent = []
            } else if !out.contains("-128") {
                say("Не получилось удалить службу. \(out.suffix(160))", error: true)
            }
            refresh()
        }
    }

    func setEnabled(_ on: Bool) {
        busy = on ? "Включаю…" : "Выключаю…"
        say(nil)
        Task {
            let ok = await api(on ? "/api/enable" : "/api/disable") != nil
            busy = nil
            if !ok { say("Служба не ответила. Попробуйте переустановить её в меню «⋯».", error: true) }
            refresh()
            if ok && on {
                try? await Task.sleep(nanoseconds: 600_000_000)
                checkAll()
            }
        }
    }

    func toggleLaunchAtLogin(_ on: Bool) {
        UserDefaults.standard.set(true, forKey: autostartKey)
        do {
            if on { try SMAppService.mainApp.register() } else { try SMAppService.mainApp.unregister() }
        } catch {
            if !on || SMAppService.mainApp.status != .requiresApproval {
                say("Не получилось изменить автозапуск: \(error.localizedDescription)", error: true)
            }
        }
        // switched off in System Settings: only the user can switch it back on, and only there
        if on && SMAppService.mainApp.status == .requiresApproval {
            say("Автозапуск выключен в настройках macOS. Включите «Пропуск» в открывшемся окне.", error: true)
            SMAppService.openSystemSettingsLoginItems()
        }
        launchAtLogin = SMAppService.mainApp.status == .enabled
    }

    private let autostartKey = "autostartDecided"
    private var autostartTried = false

    /// The icon starts at login by default. This is done once, when the service is there; after that only
    /// the checkbox in the menu and System Settings decide.
    private func autostartOnce() {
        guard !isPreview, status != nil, !autostartTried else { return }
        autostartTried = true
        guard !UserDefaults.standard.bool(forKey: autostartKey) else { return }
        // a copy started from the disk image or a build folder must not become the login item
        let path = Bundle.main.bundlePath
        guard path.hasPrefix("/Applications/") || path.hasPrefix(NSHomeDirectory() + "/Applications/") else { return }
        let item = SMAppService.mainApp
        if item.status == .notRegistered || item.status == .notFound {
            do { try item.register() } catch { NSLog("Propusk: login item: \(error)"); return }
        }
        UserDefaults.standard.set(true, forKey: autostartKey)
        launchAtLogin = item.status == .enabled
    }

    // ---- site list ----
    func loadGroups() {
        guard !isPreview else { return }
        guard let text = try? String(contentsOfFile: hostlistPath, encoding: .utf8) else { groups = []; return }
        var out = [SiteGroup]()
        for (i, raw) in text.components(separatedBy: "\n").enumerated() {
            let parts = hostlistTokens(raw.components(separatedBy: "#")[0])
            guard let first = parts.first else { continue }
            if first.hasPrefix("[") {
                var g = SiteGroup(id: first.trimmingCharacters(in: CharacterSet(charactersIn: "[]")))
                g.line = i
                for p in parts.dropFirst() {
                    if p.hasPrefix("test=") { g.tests = p.dropFirst(5).split(separator: ",").map(String.init) }
                    else if p.hasPrefix("via=") { g.tunnel = true }
                    else if p.hasPrefix("app=") { g.app = String(p.dropFirst(4)) }
                    else if p.hasPrefix("feed=") { g.service = true }
                    else if !p.contains("=") && p != "capture" { g.strategy = p }
                }
                if g.strategy == "hold" { g.service = true }
                out.append(g)
            } else if !out.isEmpty {
                let name = first.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "*."))
                out[out.count - 1].domains.append(.init(name: name, line: i))
            }
        }
        groups = out.filter { !$0.service }
        helperGroups = Set(out.filter { $0.service }.map { $0.id })
    }

    // ---- programs that need a helper group ----
    static let tgwsGroup = "tgwsproxy"

    /// TG WS Proxy (a Telegram proxy) is on this Mac.
    private var hasTgWsProxy: Bool {
        let fm = FileManager.default, home = NSHomeDirectory()
        return fm.fileExists(atPath: "/Applications/TG WS Proxy.app")
            || fm.fileExists(atPath: home + "/Applications/TG WS Proxy.app")
            || fm.fileExists(atPath: home + "/Library/Application Support/TgWsProxy")
            || NSWorkspace.shared.runningApplications.contains { $0.bundleIdentifier == "com.tgwsproxy.app" }
    }

    /// Programs with a ready-made group in the bundled default list: section, where the program lives,
    /// and the first words of the group's comment there.
    static let programGroups: [(id: String, app: String, marker: String)] = [
        ("linken", "/Applications/Linken Sphere 2.app", "# Linken Sphere:"),
        ("dolphin", "/Applications/Dolphin Anty.app", "# Dolphin Anty:"),
    ]

    /// The lines of a program's group in the bundled default list: from its comment to the next empty line.
    private func bundledGroup(_ marker: String) -> [String] {
        guard let res = Bundle.main.resourcePath,
              let text = try? String(contentsOfFile: res + "/hostlist.txt", encoding: .utf8) else { return [] }
        let lines = text.components(separatedBy: "\n")
        guard let from = lines.firstIndex(where: { $0.hasPrefix(marker) }) else { return [] }
        let rest = lines[from...]
        let to = rest.firstIndex(where: { $0.trimmingCharacters(in: .whitespaces).isEmpty }) ?? rest.endIndex
        return Array(lines[from..<to])
    }

    /// Groups that a program on this Mac needs are added to the list by themselves, once: for programs
    /// captured by name (installed after Propusk), and for TG WS Proxy, whose start-up request makes the
    /// provider choke the whole bypass for five minutes unless the service keeps it on the Mac.
    func ensureHelperGroups() {
        guard !isPreview, let s = status, s.version.compare("1.5.0", options: .numeric) != .orderedAscending,
              Date().timeIntervalSince(helperLooked) > 60 else { return }
        helperLooked = Date()
        guard var lines = readLines(), !lines.isEmpty else { return }
        func has(_ id: String) -> Bool { lines.contains { $0.hasPrefix("[\(id)]") } }
        var add = [[String]]()
        for p in Model.programGroups where !has(p.id) && FileManager.default.fileExists(atPath: p.app) {
            let block = bundledGroup(p.marker)
            if block.contains(where: { $0.hasPrefix("[\(p.id)]") }) { add.append(block) }
        }
        if !has(Model.tgwsGroup) && hasTgWsProxy {
            add.append(["# TG WS Proxy (прокси для Telegram) при каждом запуске один раз пробует запасной канал через Cloudflare.",
                        "# Провайдер в ответ на такой запрос на 5 минут глушит весь обход. Пропуск не выпускает этот запрос",
                        "# наружу, а TG WS Proxy через 3 секунды сам переходит на обычный канал, как и раньше.",
                        "# Адреса берутся из списка самого TG WS Proxy и обновляются сами.",
                        "[\(Model.tgwsGroup)] hold capture feed=tgwsproxy"])
        }
        guard !add.isEmpty else { return }
        // above «Мои сайты», so that sites added from the menu stay the last thing in the file
        var at = lines.firstIndex(where: { $0.hasPrefix("[\(SiteGroup.customID)]") }) ?? lines.count
        while at > 0, lines[at - 1].hasPrefix("#") { at -= 1 }
        var insert = [String]()
        for block in add { insert += block + [""] }
        if at > 0, !lines[at - 1].trimmingCharacters(in: .whitespaces).isEmpty { insert = [""] + insert }
        lines.insert(contentsOf: insert, at: at)
        guard writeLines(lines) else { return }
        loadGroups()
        Task { _ = await api("/api/reload") }
    }

    private func readLines() -> [String]? {
        try? String(contentsOfFile: hostlistPath, encoding: .utf8).components(separatedBy: "\n")
    }

    private func writeLines(_ lines: [String]) -> Bool {
        do {
            // in place: the folder belongs to root, the file is ours
            try lines.joined(separator: "\n").write(toFile: hostlistPath, atomically: false, encoding: .utf8)
            return true
        } catch {
            say("Не получилось сохранить список сайтов: \(error.localizedDescription)", error: true)
            return false
        }
    }

    private func writeStrategy(_ g: SiteGroup, _ strategy: String) {
        guard var lines = readLines(), g.line < lines.count else { return }
        // keep every option of the header (test=, app="…", capture, via=) and replace only the strategy
        let old = hostlistTokens(lines[g.line].components(separatedBy: "#")[0], keepQuotes: true)
        let options = old.dropFirst().filter { $0.contains("=") || $0 == "capture" }
        lines[g.line] = (["[\(g.id)]", strategy] + options).joined(separator: " ")
        _ = writeLines(lines)
    }

    /// Add a site typed in the menu to the «Мои сайты» group and check at once whether it opens.
    func addSite(_ input: String) {
        guard let host = normalizedHost(input) else {
            say("Не похоже на адрес сайта. Введите, например, example.com", error: true)
            return
        }
        loadGroups()
        if let g = groups.first(where: { $0.domains.contains { host == $0.name || host.hasSuffix("." + $0.name) } }) {
            say("\(host) уже есть в списке — в группе «\(g.title)».")
            return
        }
        guard var lines = readLines() else {
            say("Список сайтов не найден. Установите службу.", error: true)
            return
        }
        if let g = groups.first(where: { $0.isCustom }) {
            lines.insert(host, at: (g.domains.last?.line ?? g.line) + 1)
        } else {
            while lines.last?.isEmpty == true { lines.removeLast() }
            lines += ["", "# Сайты, добавленные из меню Пропуска", "[\(SiteGroup.customID)]", host, ""]
        }
        guard writeLines(lines) else { return }
        loadGroups()
        busy = "Добавляю \(host)…"
        say(nil)
        Task {
            _ = await api("/api/reload")
            let ok = await probe("https://\(host)/", strategy: nil, timeout: 10)
            busy = nil
            if ok {
                say("\(host) добавлен и открывается. Перезапускать браузер не нужно.")
            } else {
                say("\(host) добавлен, но через Пропуск пока не открылся. Нажмите «Подобрать настройки»; если не поможет — сайт заблокирован по адресу, и здесь нужен VPN.", error: true)
            }
            checkGroup(SiteGroup.customID)
        }
    }

    func removeSite(_ domain: SiteGroup.Domain, from group: SiteGroup) {
        guard group.isCustom, var lines = readLines(), domain.line < lines.count,
              hostlistTokens(lines[domain.line]).first?.lowercased() == domain.name else { return }
        lines.remove(at: domain.line)
        guard writeLines(lines) else { return }
        loadGroups()
        say("\(domain.name) убран из списка.")
        Task { _ = await api("/api/reload") }
    }

    // ---- «Проверить» ----
    /// What a check opens for a group. For YouTube that includes a real video server: the site and the
    /// video are filtered differently, and a setting can open one without the other.
    func probes(for g: SiteGroup) -> [String] {
        var list = g.probes
        if g.id == "youtube", let node = UserDefaults.standard.string(forKey: "videoNode"), isVideoNode(node) {
            list.append("https://\(node)/generate_204")
        }
        return list
    }

    private func runProbes(_ g: SiteGroup, strategy: String? = nil, timeout: Int = 10) async -> [ProbeResult] {
        let urls = probes(for: g)
        return await withTaskGroup(of: ProbeResult.self, returning: [ProbeResult].self) { tg in
            for u in urls { tg.addTask { ProbeResult(url: u, ok: await probe(u, strategy: strategy, timeout: timeout)) } }
            var r = [ProbeResult]()
            for await x in tg { r.append(x) }
            return r.sorted { $0.url < $1.url }
        }
    }

    func checkAll() {
        guard !isPreview, !checking, !picking else { return }
        loadGroups()
        let list = groups.filter { !$0.probes.isEmpty }
        guard !list.isEmpty else { return }
        checking = true
        for g in list { checks[g.id] = .running }
        Task {
            async let control = probe(controlURL, strategy: nil, timeout: 8)
            await withTaskGroup(of: (String, [ProbeResult]).self) { tg in
                for g in list { tg.addTask { (g.id, await self.runProbes(g)) } }
                for await (id, res) in tg { checks[id] = .done(res) }
            }
            let internet = await control
            let nothingOpens = list.count >= 2 && list.allSatisfy { g in checks[g.id]?.results.contains { $0.ok } == false }
            outage = !internet && nothingOpens ? .offline : (nothingOpens ? .providerBlock : .none)
            checking = false
            lastCheck = Date()
            loadRecent()
            // an outage passes by itself: look again in a minute instead of asking the user to do something
            if outage == .none {
                autoChecks = 0
            } else if autoChecks < 15 {
                autoChecks += 1
                Task {
                    try? await Task.sleep(nanoseconds: 60_000_000_000)
                    if self.outage != .none && self.stage == .on { self.checkAll() }
                }
            }
        }
    }

    func checkGroup(_ id: String) {
        guard !isPreview, let g = groups.first(where: { $0.id == id }), !g.probes.isEmpty else { return }
        checks[id] = .running
        Task { checks[id] = .done(await runProbes(g)) }
    }

    // ---- «Подобрать настройки» ----
    /// Find working settings for every group (or one). Careful by design: settings that work are never
    /// replaced, a new way must open everything twice before it is saved, and if nothing opens at all the
    /// settings stay as they are — that is an outage, not a wrong setting.
    func pick(only: String? = nil) {
        guard pickTask == nil, !isPreview else { return }
        loadGroups()
        let list = groups.filter { !$0.probes.isEmpty && !$0.tunnel && (only == nil || $0.id == only) }
        guard !list.isEmpty else { say("Список сайтов не найден. Установите службу.", error: true); return }
        if strict {
            say("Провайдер на несколько минут усилил фильтр, и подбор сейчас дал бы неверный результат. Подождите пять минут — настройки менять не нужно.", error: true)
            return
        }
        say(nil)
        picking = true
        pickTask = Task {
            defer { busy = nil; picking = false; pickTask = nil }
            func allOK(_ r: [ProbeResult]) -> Bool { !r.isEmpty && r.allSatisfy { $0.ok } }
            func pause(_ seconds: Double) async { try? await Task.sleep(nanoseconds: UInt64(seconds * 1_000_000_000)) }

            busy = "Проверяю связь с интернетом"
            guard await probe(controlURL, strategy: nil, timeout: 8) else {
                say("Интернет не отвечает, поэтому подбирать настройки сейчас бесполезно. Проверьте подключение к сети.", error: true)
                return
            }
            var good = [String](), bad = [String](), changed = [String]()
            for g in list {
                if Task.isCancelled { break }
                checks[g.id] = .running
                busy = "\(g.title): проверяю текущие настройки"
                var current = await runProbes(g)
                if !allOK(current) {
                    await pause(4)
                    if Task.isCancelled { checks[g.id] = .done(current); break }
                    current = await runProbes(g)
                }
                if allOK(current) {
                    checks[g.id] = .done(current)
                    good.append(g.title)
                    continue
                }
                let cands = candidateStrategies.filter { $0 != g.strategy }
                var chosen: (String, [ProbeResult])? = nil
                for (n, s) in cands.enumerated() {
                    if Task.isCancelled { break }
                    busy = "\(g.title): способ \(n + 1) из \(cands.count)"
                    if allOK(await runProbes(g, strategy: s, timeout: 8)) {
                        let again = await runProbes(g, strategy: s, timeout: 8)      // one lucky pass is not enough
                        if allOK(again) { chosen = (s, again); break }
                    }
                    await pause(1.5)
                }
                if let (s, res) = chosen {
                    writeStrategy(g, s)
                    checks[g.id] = .done(res)
                    good.append(g.title)
                    changed.append(g.title)
                } else {
                    checks[g.id] = .done(current)          // nothing better found: the old settings stay
                    bad.append(g.title)
                }
                loadGroups()
            }
            _ = await api("/api/reload")
            lastCheck = Date()
            if Task.isCancelled {
                say(changed.isEmpty ? "Подбор остановлен. Настройки не менялись." : "Подбор остановлен. Новые настройки сохранены для: \(changed.joined(separator: "; ")).")
            } else if bad.isEmpty {
                outage = .none
                say(changed.isEmpty ? "Всё открывается, менять настройки не пришлось."
                                    : "Готово: найдены новые настройки для: \(changed.joined(separator: "; ")). Всё открывается.")
            } else if good.isEmpty && list.count >= 2 {
                outage = .providerBlock
                say("Сейчас не открывается ничего, ни одним способом. Так бывает, когда провайдер на несколько минут блокирует обход целиком. Настройки не менялись — подождите пять минут и нажмите «Проверить».", error: true)
            } else {
                say("Не удалось открыть: \(bad.joined(separator: "; ")). Настройки для них не менялись. Если не откроются и позже, эти сайты заблокированы по адресу — для них нужен VPN.", error: true)
            }
        }
    }

    func stopPicking() {
        pickTask?.cancel()
        busy = "Останавливаю подбор"
    }

    // ---- files ----
    func openHostlist() {
        NSWorkspace.shared.open([URL(fileURLWithPath: hostlistPath)],
                                withApplicationAt: URL(fileURLWithPath: "/System/Applications/TextEdit.app"),
                                configuration: NSWorkspace.OpenConfiguration())
    }

    func openLog() {
        NSWorkspace.shared.open([URL(fileURLWithPath: logPath)],
                                withApplicationAt: URL(fileURLWithPath: "/System/Applications/Utilities/Console.app"),
                                configuration: NSWorkspace.OpenConfiguration())
    }

    func openHelp() {
        if let u = URL(string: "https://github.com/MassimoUniverse/propusk#readme") { NSWorkspace.shared.open(u) }
    }

    // ---- sample states for rendering the menu to a picture (--snapshot) ----
    init(preview: String) {
        isPreview = true
        bundledVersion = "1.6.0"
        statusLoaded = true
        func st(enabled: Bool, running: [String] = ["Linken Sphere 2"], strict: Int = 0) -> EngineStatus {
            EngineStatus(version: "1.6.0", uptime: 86_400, raw_socket: true, strategy: "", enabled: enabled, manages_proxy: true,
                         connections: 1284, active: 3, desync: 412, errors: 0, domains: 36,
                         capture: CaptureStatus(active: true, error: "", self_test: "ok", apps: ["Linken Sphere 2"],
                                                running: running, addresses: 11, live: 2),
                         strict_left: strict, held: 1)
        }
        func g(_ id: String, _ domains: [String], app: String? = nil) -> SiteGroup {
            var x = SiteGroup(id: id)
            x.strategy = "fake_badseq_md5_splitkw_tlsreckw"
            x.app = app
            x.domains = domains.enumerated().map { .init(name: $1, line: $0) }
            return x
        }
        let all = [g("youtube", ["youtube.com", "googlevideo.com", "ytimg.com"]),
                   g("blocked", ["discord.com", "x.com", "rutracker.org", "linkedin.com"]),
                   g("meta", ["instagram.com", "facebook.com", "whatsapp.com"]),
                   g("my", ["example.org", "habr.com"]),
                   g("linken", ["ls.app", "linkensphere.com"], app: "Linken Sphere 2")]
        func ok(_ x: SiteGroup, fail: Set<String> = []) -> CheckState {
            .done(x.probes.map { ProbeResult(url: $0, ok: !fail.contains(URL(string: $0)?.host ?? "")) })
        }
        let now = Date()
        switch preview {
        case "notinstalled":
            installed = false
        case "broken":
            installed = true
        case "off":
            installed = true; status = st(enabled: false); groups = all
        case "problem":
            installed = true; status = st(enabled: true); groups = all; lastCheck = now.addingTimeInterval(-40)
            for x in all { checks[x.id] = ok(x, fail: ["instagram.com", "facebook.com"]) }
            recent = [RecentItem(host: "www.youtube.com", when: now.addingTimeInterval(-20), ok: true, app: nil),
                      RecentItem(host: "www.instagram.com", when: now.addingTimeInterval(-65), ok: false, app: nil)]
            message = "Не удалось открыть: Instagram, Facebook, WhatsApp. Скорее всего, эти сайты заблокированы по адресу — для них нужен VPN. Остальное работает."
            messageIsError = true
        case "blocked":
            installed = true; status = st(enabled: true); groups = all; lastCheck = now.addingTimeInterval(-20)
            for x in all { checks[x.id] = .done(x.probes.map { ProbeResult(url: $0, ok: false) }) }
            outage = .providerBlock
        case "strict":
            installed = true; status = st(enabled: true, strict: 215); groups = all; lastCheck = now.addingTimeInterval(-15)
            for x in all { checks[x.id] = ok(x, fail: x.id == "blocked" ? ["discord.com", "x.com"] : []) }
        case "checking":
            installed = true; status = st(enabled: true); groups = all; checking = true
            for x in all { checks[x.id] = .running }
        case "picking":
            installed = true; status = st(enabled: true); groups = all; lastCheck = now.addingTimeInterval(-300)
            for x in all { checks[x.id] = ok(x) }
            checks["blocked"] = .running
            busy = "Discord, X, rutracker: способ 3 из 13"
            picking = true
        default:   // "on"
            installed = true; status = st(enabled: true); groups = all; lastCheck = now.addingTimeInterval(-95)
            for x in all { checks[x.id] = ok(x) }
            recent = [RecentItem(host: "www.youtube.com", when: now.addingTimeInterval(-20), ok: true, app: nil),
                      RecentItem(host: "api.ls.app", when: now.addingTimeInterval(-50), ok: true, app: "Linken Sphere 2"),
                      RecentItem(host: "discord.com", when: now.addingTimeInterval(-340), ok: true, app: nil),
                      RecentItem(host: "rutracker.org", when: now.addingTimeInterval(-3400), ok: true, app: nil)]
        }
    }
}
