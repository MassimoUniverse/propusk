import Foundation

/// Addresses that accept connections and then never answer a TLS hello. A program that has several servers
/// moves on as soon as a connection fails, but waits out its whole timeout while a server is merely silent —
/// again and again, for minutes. After three such connections in a row new ones are refused at once; one is let
/// through every `pause` seconds to see whether the address answers again.
final class SilentAddresses {
    private struct Entry { var silent = 0; var next = Date.distantPast; var lastStart = Date.distantPast }
    private var entries = [String: Entry]()
    private let lock = NSLock()
    let limit = 3
    let pause: Double
    private(set) var refused = 0

    init(pause: Double = 15) { self.pause = pause }

    /// May a new connection go to this address now?
    func admits(_ key: String) -> Bool {
        lock.lock(); defer { lock.unlock() }
        guard var e = entries[key], e.silent >= limit else { return true }
        let now = Date()
        if now < e.next { refused += 1; return false }
        e.next = now.addingTimeInterval(pause)                    // this one goes and looks
        entries[key] = e
        return true
    }

    /// A hello sent on a connection opened at `start` was never answered.
    func silent(_ key: String, start: Date) {
        lock.lock(); defer { lock.unlock() }
        var e = entries[key] ?? Entry()
        e.silent += 1
        e.lastStart = max(e.lastStart, start)
        if e.silent >= limit { e.next = Date().addingTimeInterval(pause) }
        entries[key] = e
        if e.silent == limit { Log.i("\(key) accepts connections but has left \(limit) in a row without an answer: refusing new ones, a try every \(Int(pause)) s") }
        if entries.count > 500 { entries = entries.filter { Date().timeIntervalSince($0.value.lastStart) < 600 } }
    }

    func answered(_ key: String) {
        lock.lock(); defer { lock.unlock() }
        guard let e = entries.removeValue(forKey: key), e.silent >= limit else { return }
        Log.i("\(key) answers again")
    }

    var count: Int { lock.lock(); defer { lock.unlock() }; return entries.values.filter { $0.silent >= limit }.count }
}
