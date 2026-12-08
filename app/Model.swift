import AppKit
import Foundation
import ServiceManagement

let appDir = "/Library/Application Support/Propusk"
let hostlistPath = appDir + "/hostlist.txt"
let logPath = "/Library/Logs/Propusk.log"
let daemonPlist = "/Library/LaunchDaemons/local.propusk.plist"
let proxyBase = "http://127.0.0.1:1080"

/// Strategies tried by «Подобрать», best first. The group's current one is always tried first.
let candidateStrategies = [
    "fake_badseq_md5_splitkw_tlsreckw",
    "splitkw_tlsreckw",
    "fake_badseq_md5",
    "seqovl568_blob4pda",                       // zapret 2.0 "general": fake start of stream for a whitelisted site
    "fake_badseq_md5_blob4pda",
    "seqovl652_blobgoogle_split2",              // zapret 2.0 "ALT2"
    "fake_badseq_md5_blobsferum",
    "seqovl568_blob4pda_splitkw_tlsreckw",
    "fake_md5_splitkw_tlsreckw",
    "fake_badseq_splitkw_tlsreckw",
    "fake_badsum_splitkw_tlsreckw",
    "fake_md5",
    "fake_badsum",
    "splitsld_tlsrecsld",
    "fsplit_md5_splitkw",
    "fake_ttl4_splitkw_tlsreckw",
    "fake_ttl6_splitkw_tlsreckw",
    "fake_ttl8_splitkw_tlsreckw",
    "fake_ttl5_rep3_disorder_splitkw",
    "split1_tlsrec1_splitkw_tlsreckw",
    "disorder_splitkw",
]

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
}

/// Transparent capture of programs that ignore the system proxy (hostlist groups with app=).
struct CaptureStatus: Decodable {
    let active: Bool
    let error: String
    let self_test: String
    let apps: [String]
    let running: [String]
    let addresses: Int
}

/// Split a hostlist line on blanks, keeping "quoted parts" together (same rule as the engine).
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

struct Group: Identifiable {
    let id: String          // section name
    var strategy: String
    var tests: [String]
    var line: Int           // header line index in the file
    var tunnel = false      // via= upstream proxy: nothing to pick
    var app: String? = nil  // program captured transparently
    var title: String {
        switch id {
        case "youtube": return "YouTube"
        case "blocked": return "Discord, X, rutracker…"
        case "meta": return "Instagram, Facebook, WhatsApp"
        case "linken": return "Linken Sphere"
        default: return id
        }
    }
}

enum CheckState: Equatable { case unknown, running, ok(Int, Int), fail(Int, Int) }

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
/// Success = the whole response arrived (curl exit 0) with some HTTP status. A 200 that then
/// freezes after a few KB is the DPI throttling the connection, so it counts as a failure.
func probe(_ url: String, strategy: String?, timeout: Int) async -> Bool {
    let proxy = strategy.map { "socks5h://\($0):x@127.0.0.1:1080" } ?? proxyBase
    let (code, out) = await runProcess("/usr/bin/curl", ["-s", "-o", "/dev/null", "-m", String(timeout),
                                                         "-w", "%{http_code}", "-x", proxy, url])
    return code == 0 && !out.isEmpty && out != "000"
}

// MARK: - model

@MainActor
final class Model: ObservableObject {
    @Published var status: EngineStatus?
    @Published var installed = FileManager.default.fileExists(atPath: daemonPlist)
    @Published var busy: String?            // shown as a spinner line
    @Published var message: String?
    @Published var groups: [Group] = []
    @Published var checks: [String: CheckState] = [:]
    @Published var launchAtLogin = SMAppService.mainApp.status == .enabled

    let bundledEngine = Bundle.main.resourcePath.map { $0 + "/propusk-engine" } ?? ""
    @Published var bundledVersion = ""
    private var timer: Timer?
    private let session: URLSession = {
        let c = URLSessionConfiguration.ephemeral
        c.connectionProxyDictionary = [kCFNetworkProxiesHTTPEnable as String: false,
                                       kCFNetworkProxiesProxyAutoConfigEnable as String: false]
        c.timeoutIntervalForRequest = 2
        return URLSession(configuration: c)
    }()

    init() {
        Task {
            let (_, v) = await runProcess(bundledEngine, ["--version"])
            bundledVersion = v.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        loadGroups()
        refresh()
        timer = Timer.scheduledTimer(withTimeInterval: 4, repeats: true) { [weak self] _ in
            Task { @MainActor in self?.refresh() }
        }
    }

    var running: Bool { status != nil }
    var needsUpdate: Bool {
        guard let s = status, !bundledVersion.isEmpty else { return false }
        return s.version != bundledVersion
    }
    var iconName: String {
        guard let s = status else { return installed ? "exclamationmark.shield" : "shield" }
        return s.enabled ? "checkmark.shield.fill" : "shield.slash"
    }

    func refresh() {
        installed = FileManager.default.fileExists(atPath: daemonPlist)
        var req = URLRequest(url: URL(string: proxyBase + "/status")!)
        req.timeoutInterval = 2
        session.dataTask(with: req) { d, _, _ in
            let s = d.flatMap { try? JSONDecoder().decode(EngineStatus.self, from: $0) }
            Task { @MainActor in self.status = s }
        }.resume()
    }

    private func api(_ path: String) async -> Bool {
        var req = URLRequest(url: URL(string: proxyBase + path)!)
        req.httpMethod = "POST"
        req.setValue("1", forHTTPHeaderField: "X-Propusk")
        req.timeoutInterval = 30
        guard let (_, r) = try? await session.data(for: req) else { return false }
        return (r as? HTTPURLResponse)?.statusCode == 200
    }

    // ---- service ----
    func install() {
        guard let res = Bundle.main.resourcePath else { return }
        busy = needsUpdate ? "Обновляю службу…" : "Устанавливаю службу…"
        message = nil
        Task {
            let (ok, out) = await runAsAdmin(res + "/install.sh", [res, NSUserName()],
                                             prompt: "Пропуск: нужен пароль администратора, чтобы установить службу обхода блокировок.")
            busy = nil
            if ok {
                message = "Служба установлена и работает."
                loadGroups()
            } else if out.contains("-128") {
                message = nil   // user pressed Cancel
            } else {
                message = "Не получилось: \(out.suffix(200))"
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
            message = ok ? "Служба удалена, системный прокси выключен." : (out.contains("-128") ? nil : "Не получилось: \(out.suffix(200))")
            refresh()
        }
    }

    func setEnabled(_ on: Bool) {
        busy = on ? "Включаю…" : "Выключаю…"
        Task {
            let ok = await api(on ? "/api/enable" : "/api/disable")
            busy = nil
            if !ok { message = "Служба не ответила." }
            refresh()
        }
    }

    func toggleLaunchAtLogin(_ on: Bool) {
        do {
            if on { try SMAppService.mainApp.register() } else { try SMAppService.mainApp.unregister() }
        } catch {
            message = "Автозапуск: \(error.localizedDescription)"
        }
        launchAtLogin = SMAppService.mainApp.status == .enabled
    }

    // ---- hostlist groups ----
    func loadGroups() {
        guard let text = try? String(contentsOfFile: hostlistPath, encoding: .utf8) else { groups = []; return }
        var out = [Group]()
        for (i, raw) in text.components(separatedBy: "\n").enumerated() {
            let line = raw.components(separatedBy: "#")[0]
            let parts = hostlistTokens(line)
            guard let first = parts.first, first.hasPrefix("[") else { continue }
            let name = first.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
            var strat = "", tests = [String](), tunnel = false, app: String? = nil
            for p in parts.dropFirst() {
                if p.hasPrefix("test=") { tests = p.dropFirst(5).split(separator: ",").map(String.init) }
                else if p.hasPrefix("via=") { tunnel = true }
                else if p.hasPrefix("app=") { app = String(p.dropFirst(4)) }
                else if !p.contains("=") && p != "capture" { strat = p }
            }
            out.append(Group(id: name, strategy: strat, tests: tests, line: i, tunnel: tunnel, app: app))
        }
        groups = out
    }

    private func writeStrategy(_ g: Group, _ strategy: String) {
        guard var lines = try? String(contentsOfFile: hostlistPath, encoding: .utf8).components(separatedBy: "\n"),
              g.line < lines.count else { return }
        // keep every option of the header (test=, app="…", capture, via=) and replace only the strategy
        let old = hostlistTokens(lines[g.line].components(separatedBy: "#")[0], keepQuotes: true)
        let options = old.dropFirst().filter { $0.contains("=") || $0 == "capture" }
        lines[g.line] = (["[\(g.id)]", strategy] + options).joined(separator: " ")
        do {
            // in place: the folder is root-owned, the file is ours
            try lines.joined(separator: "\n").write(toFile: hostlistPath, atomically: false, encoding: .utf8)
        } catch {
            message = "Не могу записать список: \(error.localizedDescription)"
        }
    }

    // ---- «Проверить» ----
    func checkAll() {
        loadGroups()
        busy = "Проверяю сайты…"
        message = nil
        for g in groups { checks[g.id] = .running }
        Task {
            await withTaskGroup(of: Void.self) { tg in
                for g in groups {
                    tg.addTask {
                        let results = await withTaskGroup(of: Bool.self, returning: [Bool].self) { inner in
                            for u in g.tests { inner.addTask { await probe(u, strategy: nil, timeout: 10) } }
                            var r = [Bool](); for await x in inner { r.append(x) }; return r
                        }
                        let ok = results.filter { $0 }.count
                        await MainActor.run {
                            self.checks[g.id] = ok == results.count ? .ok(ok, results.count) : .fail(ok, results.count)
                        }
                    }
                }
            }
            busy = nil
        }
    }

    // ---- «Подобрать» ----
    func pickAll() {
        loadGroups()
        guard !groups.isEmpty else { message = "Список сайтов не найден — установите службу."; return }
        message = nil
        Task {
            var report = [String]()
            for g in groups where !g.tests.isEmpty && !g.tunnel {
                checks[g.id] = .running
                let cands = [g.strategy] + candidateStrategies.filter { $0 != g.strategy }
                var best: (String, Int)? = nil
                for (n, s) in cands.enumerated() {
                    busy = "\(g.title): пробую вариант \(n + 1) из \(cands.count)…"
                    let results = await withTaskGroup(of: Bool.self, returning: [Bool].self) { inner in
                        for u in g.tests { inner.addTask { await probe(u, strategy: s, timeout: 8) } }
                        var r = [Bool](); for await x in inner { r.append(x) }; return r
                    }
                    let ok = results.filter { $0 }.count
                    if ok > (best?.1 ?? 0) { best = (s, ok) }
                    if ok == g.tests.count { break }
                }
                if let (s, ok) = best {
                    if s != g.strategy { writeStrategy(g, s) }
                    checks[g.id] = ok == g.tests.count ? .ok(ok, g.tests.count) : .fail(ok, g.tests.count)
                    report.append("\(g.title): \(ok == g.tests.count ? "работает" : "частично (\(ok)/\(g.tests.count))")")
                } else {
                    checks[g.id] = .fail(0, g.tests.count)
                    report.append("\(g.title): ничего не подошло")
                }
                loadGroups()
            }
            busy = nil
            _ = await api("/api/reload")
            message = report.joined(separator: "\n")
        }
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
}
