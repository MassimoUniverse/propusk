import Darwin
import Foundation

// MARK: - protocol parsing

struct HostInfo {
    let kind: String       // "tls" or "http"
    let name: String
    let offset: Int        // absolute offset of the hostname in the payload
    let length: Int
}

private func u16(_ d: [UInt8], _ p: Int) -> Int { Int(d[p]) << 8 | Int(d[p + 1]) }

/// SNI of a TLS ClientHello.
func parseSNI(_ d: [UInt8]) -> HostInfo? {
    guard d.count >= 44, d[0] == 0x16, d[5] == 0x01 else { return nil }
    var p = 5 + 4 + 2 + 32
    guard p < d.count else { return nil }
    p += 1 + Int(d[p])                       // session id
    guard p + 2 <= d.count else { return nil }
    p += 2 + u16(d, p)                       // cipher suites
    guard p < d.count else { return nil }
    p += 1 + Int(d[p])                       // compression
    guard p + 2 <= d.count else { return nil }
    let end = min(p + 2 + u16(d, p), d.count)
    p += 2
    while p + 4 <= end {
        let et = u16(d, p), el = u16(d, p + 2)
        p += 4
        if et == 0 && el >= 5 {
            guard p + 5 <= d.count else { return nil }
            let nl = u16(d, p + 3)
            guard p + 5 + nl <= d.count else { return nil }
            let name = String(decoding: d[(p + 5)..<(p + 5 + nl)], as: UTF8.self)
            return HostInfo(kind: "tls", name: name, offset: p + 5, length: nl)
        }
        p += el
    }
    return nil
}

let httpMethods = ["GET ", "POST ", "HEAD ", "PUT ", "OPTIONS ", "DELETE ", "PATCH "].map { Array($0.utf8) }

func startsWithHTTPMethod(_ d: [UInt8]) -> Bool {
    httpMethods.contains { d.count >= $0.count && Array(d[0..<$0.count]) == $0 }
}

func findBytes(_ hay: [UInt8], _ needle: [UInt8], from: Int = 0) -> Int? {
    guard needle.count > 0, hay.count >= needle.count else { return nil }
    var i = from
    while i <= hay.count - needle.count {
        if hay[i] == needle[0] && Array(hay[i..<(i + needle.count)]) == needle { return i }
        i += 1
    }
    return nil
}

func parseHTTPHost(_ d: [UInt8]) -> HostInfo? {
    guard startsWithHTTPMethod(d) else { return nil }
    let lower = d.map { ($0 >= 65 && $0 <= 90) ? $0 + 32 : $0 }
    guard let i = findBytes(lower, Array("\r\nhost:".utf8)) else { return nil }
    var j = i + 7
    while j < d.count && d[j] == 32 { j += 1 }
    guard let k = findBytes(d, [13, 10], from: j) else { return nil }
    return HostInfo(kind: "http", name: String(decoding: d[j..<k], as: UTF8.self), offset: j, length: k - j)
}

func targetInfo(_ d: [UInt8]) -> HostInfo? { parseSNI(d) ?? parseHTTPHost(d) }

func randomizeSpan(_ d: [UInt8], _ off: Int, _ len: Int) -> [UInt8] {
    var out = d
    let letters = Array("abcdefghijklmnopqrstuvwxyz".utf8)
    for i in off..<min(off + len, out.count) where out[i] != 46 { out[i] = letters.randomElement()! }
    return out
}

/// Split the first TLS record into several records at absolute offsets.
func tlsRecordSplit(_ d: [UInt8], _ cuts: [Int]) -> [UInt8] {
    guard d.count >= 5 else { return d }
    let reclen = u16(d, 3)
    let bodyEnd = min(5 + reclen, d.count)
    let body = Array(d[5..<bodyEnd])
    let rest = Array(d[bodyEnd...])
    let ks = Array(Set(cuts.map { $0 - 5 }.filter { $0 > 0 && $0 < body.count })).sorted()
    guard !ks.isEmpty else { return d }
    var out = [UInt8]()
    let bounds = [0] + ks + [body.count]
    for i in 0..<(bounds.count - 1) {
        let n = bounds[i + 1] - bounds[i]
        out += d[0..<3]
        out.be16(UInt16(n))
        out += body[bounds[i]..<bounds[i + 1]]
    }
    return out + rest
}

// ClientHello for www.google.com — the exact fake that passed all tests on 2026-11-16.
let fakeClientHello: [UInt8] = hexBytes(fakeClientHelloHex)
let fakeHTTP: [UInt8] = Array("GET / HTTP/1.1\r\nHost: www.iana.org\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\n\r\n".utf8)

/// Named fake payloads ("blob<name>" token): 4pda, google, sferum, onetrust, 5ka, stun, zero.
let blobs: [String: [UInt8]] = {
    var d = blobHex.mapValues(hexBytes)
    d["zero"] = [UInt8](repeating: 0, count: 256)
    return d
}()

/// `n` bytes of `blob`, repeated as needed (seqovl pattern).
func pattern(_ blob: [UInt8], _ n: Int) -> [UInt8] {
    guard !blob.isEmpty, n > 0 else { return [] }
    var out = [UInt8]()
    out.reserveCapacity(n)
    while out.count < n { out += blob.prefix(n - out.count) }
    return out
}

/// The template ClientHello with another server name (all enclosing lengths fixed up).
func makeClientHello(sni: String) -> [UInt8] {
    let tpl = fakeClientHello
    guard let h = parseSNI(tpl), !sni.isEmpty, sni.utf8.count < 250 else { return tpl }
    let name = Array(sni.utf8)
    let delta = name.count - h.length
    var out = Array(tpl[0..<h.offset]) + name + Array(tpl[(h.offset + h.length)...])
    func add16(_ pos: Int) {
        let v = (Int(out[pos]) << 8 | Int(out[pos + 1])) + delta
        out[pos] = UInt8(v >> 8); out[pos + 1] = UInt8(v & 0xFF)
    }
    add16(3)                 // TLS record length
    add16(7)                 // handshake length (low 16 bits of the 24-bit field)
    add16(h.offset - 2)      // host name length
    add16(h.offset - 5)      // server name list length
    add16(h.offset - 7)      // SNI extension length
    // total extensions length sits right after the compression methods
    var p = 5 + 4 + 2 + 32
    p += 1 + Int(tpl[p])
    p += 2 + (Int(tpl[p]) << 8 | Int(tpl[p + 1]))
    p += 1 + Int(tpl[p])
    add16(p)
    return out
}

func hexBytes(_ s: String) -> [UInt8] {
    var out = [UInt8]()
    var it = s.utf8.makeIterator()
    func nib(_ c: UInt8) -> UInt8 { c <= 57 ? c - 48 : (c | 32) - 87 }
    while let a = it.next(), let b = it.next() { out.append(nib(a) << 4 | nib(b)) }
    return out
}

// MARK: - split markers

let keywords = ["googlevideo", "youtube", "ytimg", "ggpht", "youtu", "instagram", "facebook",
                "fbcdn", "whatsapp", "discord", "twitter", "twimg", "rutracker", "linkedin",
                "licdn", "patreon", "medium", "soundcloud", "signal", "proton", "tiktok", "x.com"]

let namedMarkers: Set<String> = ["sni", "mid", "sld", "end", "rec", "kw", "labels"]

func validMarker(_ m: String) -> Bool {
    if Int(m) != nil || namedMarkers.contains(m) { return true }
    return m.hasPrefix("sni") && Int(m.dropFirst(3)) != nil
}

private func sldPos(_ h: HostInfo) -> [Int] {
    let labels = h.name.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
    if labels.count >= 2 {
        let start = labels.dropLast(2).joined(separator: ".").count + (labels.count > 2 ? 1 : 0)
        return [h.offset + start + max(1, labels[labels.count - 2].count / 2)]
    }
    return [h.offset + max(1, h.length / 2)]
}

/// Absolute payload offsets for a marker (see Strategy docs).
func markerPositions(_ m: String, _ h: HostInfo?) -> [Int] {
    if let n = Int(m) { return [n] }
    guard let h = h else { return [] }
    switch m {
    case "sni": return [h.offset]
    case "mid": return [h.offset + max(1, h.length / 2)]
    case "end": return [h.offset + h.length]
    case "sld": return sldPos(h)
    case "kw":
        let low = h.name.lowercased()
        for kw in keywords {
            if let r = low.range(of: kw) {
                return [h.offset + low.distance(from: low.startIndex, to: r.lowerBound) + max(1, kw.count / 2)]
            }
        }
        return sldPos(h)
    case "labels":
        var out = [Int](), pos = 0
        for lab in h.name.split(separator: ".", omittingEmptySubsequences: false) {
            if lab.count > 3 { out.append(h.offset + pos + lab.count / 2) }
            pos += lab.count + 1
        }
        return out.isEmpty ? [h.offset + max(1, h.length / 2)] : out
    default:
        if m.hasPrefix("sni"), let n = Int(m.dropFirst(3)) { return [h.offset + min(h.length, n)] }
        return []
    }
}

// MARK: - strategy

/// Tokens joined by "_", e.g. fake_badseq_md5_splitkw_tlsreckw or seqovl568_blob4pda
///   none | fake | fakerand | ttlN | badsum | badseq | md5 | repN | split<marker> |
///   tlsrec<marker> | fsplit | disorder | delayN |
///   seqovlN      — zapret's "multisplit:seqovl": a segment that starts N bytes before the real data,
///                  filled with the pattern, and ends with the first real piece (default split: byte 1)
///   blob<name>   — which fake / pattern to use: 4pda, google, sferum, onetrust, 5ka, stun, zero
///   sni:<host>   — fake ClientHello generated for this server name
///   hold         — never let a TLS connection to this host out: the ClientHello is swallowed and the
///                  client is left to time out (for hosts whose mere ClientHello makes the provider
///                  clamp down on the whole line); anything that is not TLS passes untouched
/// markers: N, sni, sniN, mid, sld, kw, labels, end, rec (record boundary)
final class Strategy: CustomStringConvertible {
    let spec: String
    var none = false, fake = false, fakerand = false
    var hold = false
    var ttl: UInt8? = nil
    var badsum = false, badseq = false, md5 = false
    var rep = 1
    var splits = [String]()
    var tlsrec = [String]()
    var fsplit = false, disorder = false
    var delay: Double = 0
    var seqovl = 0
    var blob: [UInt8]? = nil       // explicit fake / pattern

    var description: String { spec }

    init(_ s: String) throws {
        spec = s.isEmpty ? "none" : s
        let toks = spec.lowercased().replacingOccurrences(of: ",", with: "_").split(separator: "_").map(String.init)
        for t in toks {
            switch t {
            case "none": none = true
            case "hold": hold = true; none = true
            case "fake": fake = true
            case "fakerand": fake = true; fakerand = true
            case "badsum": badsum = true
            case "badseq": badseq = true
            case "md5": md5 = true
            case "fsplit": fsplit = true
            case "disorder": disorder = true
            default:
                if t.hasPrefix("ttl"), let n = UInt8(t.dropFirst(3)) { ttl = n }
                else if t.hasPrefix("rep"), let n = Int(t.dropFirst(3)) { rep = max(1, n) }
                else if t.hasPrefix("delay"), let n = Int(t.dropFirst(5)) { delay = Double(n) / 1000 }
                else if t.hasPrefix("seqovl"), let n = Int(t.dropFirst(6)), n > 0, n <= 1300 { seqovl = n }
                else if t.hasPrefix("blob") {
                    guard let b = blobs[String(t.dropFirst(4))] else { throw NetError(description: "unknown blob: \(t)") }
                    blob = b
                } else if t.hasPrefix("sni:"), t.count > 4 { blob = makeClientHello(sni: String(t.dropFirst(4))) }
                else if t.hasPrefix("tlsrec") {
                    let v = t.dropFirst(6).isEmpty ? "mid" : String(t.dropFirst(6))
                    guard validMarker(v) else { throw NetError(description: "bad tlsrec: \(t)") }
                    tlsrec.append(v)
                } else if t.hasPrefix("split") {
                    let v = String(t.dropFirst(5))
                    guard validMarker(v) else { throw NetError(description: "bad split: \(t)") }
                    splits.append(v)
                } else {
                    throw NetError(description: "unknown strategy token: \(t)")
                }
            }
        }
        if (fsplit || disorder) && splits.isEmpty { splits = ["mid"] }
        if seqovl > 0 && splits.isEmpty { splits = ["1"] }
    }

    var needsRaw: Bool { !none && (fake || fsplit || disorder || seqovl > 0) }
}

/// Send the client's first payload upstream according to the strategy. Returns a short mode tag.
func desyncSend(up: Int32, data input: [UInt8], st: Strategy, inj: Injector, dst: String, dport: UInt16) throws -> String {
    if st.none { try sendAll(up, input); return "plain" }
    var data = input
    let info = targetInfo(data)
    var cuts = st.splits.filter { $0 != "rec" }.flatMap { markerPositions($0, info) }
    var garbage = info.map { randomizeSpan(data, $0.offset, $0.length) }
        ?? (0..<data.count).map { _ in UInt8.random(in: 0...255) }

    if !st.tlsrec.isEmpty, let h = info, h.kind == "tls", data.count >= 5 {
        let reclen = Int(data[3]) << 8 | Int(data[4])
        let rcs = Array(Set(st.tlsrec.flatMap { markerPositions($0, h) }.filter { $0 > 5 && $0 < 5 + reclen })).sorted()
        if !rcs.isEmpty {
            data = tlsRecordSplit(data, rcs)
            garbage = tlsRecordSplit(garbage, rcs)
            // inserted 5-byte headers shift later offsets; a TCP cut at a record cut lands after the new header
            var shifted = cuts.map { c in c + 5 * rcs.filter { c >= $0 }.count }
            if st.splits.contains("rec") { shifted += rcs.enumerated().map { $1 + 5 * $0 } }
            cuts = shifted
        }
    }
    let sorted = Array(Set(cuts.filter { $0 > 0 && $0 < data.count })).sorted()
    let bounds = [0] + sorted + [data.count]
    let segs: [(Int, ArraySlice<UInt8>)] = (0..<(bounds.count - 1)).map { (bounds[$0], data[bounds[$0]..<bounds[$0 + 1]]) }

    // The kernel may merge back-to-back writes into one TCP segment, which undoes the split.
    // After each piece, wait (up to 20 ms) until snd_nxt shows it actually left.
    let base = tcpSeq(up)?.snd
    func waitSent(_ upto: Int) {
        guard let b = base else { usleep(2000); return }
        let target = b &+ UInt32(upto)
        for _ in 0..<100 {
            if let now = tcpSeq(up)?.snd, Int32(bitPattern: now &- target) >= 0 { return }
            usleep(200)
        }
    }

    if !st.needsRaw || !inj.ok {
        for (i, (off, s)) in segs.enumerated() {
            try sendAll(up, s)
            if i + 1 < segs.count {
                waitSent(off + s.count)
                if st.delay > 0 { Thread.sleep(forTimeInterval: st.delay) }
            }
        }
        return "split\(segs.count)" + (st.tlsrec.isEmpty ? "" : "+rec")
    }

    guard let (src, sport) = localAddress(up), let (seq0, ack) = tcpSeq(up) else {
        try sendAll(up, data)
        return "noinfo"
    }
    let fttl = st.ttl ?? 64
    let fseq: (UInt32) -> UInt32 = { st.badseq ? $0 &- 10000 : $0 }
    let fack = st.badseq ? ack &- 66000 : ack

    func fakePkt(_ seq: UInt32, _ payload: [UInt8]) throws {
        for _ in 0..<st.rep {
            try inj.send(src: src, sport: sport, dst: dst, dport: dport, seq: fseq(seq), ack: fack,
                         payload: payload, ttl: fttl, badsum: st.badsum, md5: st.md5)
        }
    }

    if st.fake {
        let fk: [UInt8]
        if let b = st.blob { fk = b }
        else if info?.kind == "http" { fk = fakeHTTP }
        else if st.fakerand && info?.kind == "tls" { fk = garbage }
        else { fk = fakeClientHello }
        try fakePkt(seq0, fk)
        if st.delay > 0 { Thread.sleep(forTimeInterval: st.delay) }
    }
    if st.seqovl > 0, let first = segs.first {
        // The DPI takes this packet for the start of the stream and reads the pattern's server name.
        // The server cuts off everything before its expected sequence number and keeps only the real piece
        // (which the kernel then sends once more on its own — a harmless duplicate).
        let pat = pattern(st.blob ?? blobs["4pda"]!, st.seqovl)
        try inj.send(src: src, sport: sport, dst: dst, dport: dport, seq: seq0 &- UInt32(st.seqovl), ack: ack,
                     payload: pat + Array(first.1))
        if st.delay > 0 { Thread.sleep(forTimeInterval: st.delay) }
    }
    if st.disorder && segs.count > 1 {
        for (off, s) in segs.dropFirst().reversed() {
            try inj.send(src: src, sport: sport, dst: dst, dport: dport, seq: seq0 &+ UInt32(off), ack: ack,
                         payload: Array(s))
        }
    }
    for (i, (off, s)) in segs.enumerated() {
        let g = Array(garbage[off..<min(garbage.count, off + s.count)])
        if st.fsplit { try fakePkt(seq0 &+ UInt32(off), g) }
        try sendAll(up, s)
        if i + 1 < segs.count || st.fsplit { waitSent(off + s.count) }
        if st.fsplit { try fakePkt(seq0 &+ UInt32(off), g) }
        if st.delay > 0 && i + 1 < segs.count { Thread.sleep(forTimeInterval: st.delay) }
    }
    return "desync"
}
