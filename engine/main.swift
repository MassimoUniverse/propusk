import Darwin
import Foundation

signal(SIGPIPE, SIG_IGN)

var cfg = Config()
var args = Array(CommandLine.arguments.dropFirst())
func usage() -> Never {
    print("""
    propusk-engine \(engineVersion) — zapret-style DPI bypass proxy for macOS
      -l, --listen ADDR        listen address (127.0.0.1)
      -p, --port N             port (1080)
      -s, --strategy SPEC      default strategy (\(cfg.strategy))
          --hostlist FILE      domains to desync (format in the file header)
          --all                desync every host, not only the hostlist
          --state FILE         where to keep on/off state
          --manage-proxy       set the system PAC proxy on all interfaces (root)
          --capture-port N     transparent port for programs listed with app= (root, uses pf)
          --logfile FILE       log here (rotated at 2 MB) instead of stderr
      -v, --verbose
    """)
    exit(0)
}
while !args.isEmpty {
    let a = args.removeFirst()
    func val() -> String { if args.isEmpty { usage() }; return args.removeFirst() }
    switch a {
    case "-l", "--listen": cfg.listen = val()
    case "-p", "--port": cfg.port = UInt16(val()) ?? 1080
    case "-s", "--strategy": cfg.strategy = val()
    case "--hostlist": cfg.hostlist = val()
    case "--all": cfg.all = true
    case "--state": cfg.stateFile = val()
    case "--manage-proxy": cfg.manageSystemProxy = true
    case "--capture-port": cfg.capturePort = UInt16(val()) ?? 0
    case "--logfile": Log.path = val()
    case "--first-wait": cfg.firstWait = Double(val()) ?? 2
    case "--connect-timeout": cfg.connectTimeout = Double(val()) ?? 4
    case "--fallback": cfg.fallback = val()
    case "--hello-wait": cfg.helloWait = Double(val()) ?? 2.5
    case "-v", "--verbose": Log.level = .debug
    case "--version": print(engineVersion); exit(0)
    default: usage()
    }
}
var rl = rlimit()
if getrlimit(RLIMIT_NOFILE, &rl) == 0 {
    rl.rlim_cur = min(rl.rlim_max, 65536)
    setrlimit(RLIMIT_NOFILE, &rl)
}
do {
    let server = try Server(cfg)
    // launchd stops the service with SIGTERM: take the pf rules down before leaving
    var sources = [DispatchSourceSignal]()
    for sig in [SIGTERM, SIGINT] {
        signal(sig, SIG_IGN)
        let src = DispatchSource.makeSignalSource(signal: sig, queue: .global())
        src.setEventHandler { server.shutdown(); exit(0) }
        src.resume()
        sources.append(src)
    }
    try server.serve()
} catch {
    Log.w("fatal: \(error)")
    exit(1)
}
