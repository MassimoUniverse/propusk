import AppKit
import ServiceManagement
import SwiftUI

@main
enum Main {
    @MainActor static func main() {
        let a = CommandLine.arguments
        if let i = a.firstIndex(of: "--snapshot"), a.count > i + 2 {
            // developer aid: draw the menu in a sample state to a PNG and exit
            Snapshot.render(state: a[i + 1], to: a[i + 2], dark: a.contains("--dark"), expanded: a.contains("--expanded"))
            return
        }
        if a.contains("--login-item") {
            // developer aid: print the state of "start at login" and exit
            let names: [SMAppService.Status: String] = [.enabled: "enabled", .notRegistered: "not registered",
                                                        .requiresApproval: "switched off in System Settings", .notFound: "not found"]
            print(names[SMAppService.mainApp.status] ?? "unknown")
            return
        }
        PropuskApp.main()
    }
}

struct PropuskApp: App {
    @StateObject private var model = Model()

    var body: some Scene {
        MenuBarExtra {
            MenuView().environmentObject(model)
        } label: {
            Image(systemName: model.iconName)
        }
        .menuBarExtraStyle(.window)
    }
}

// MARK: - wording helpers

/// Russian plural form: plural(2, "соединение", "соединения", "соединений").
func plural(_ n: Int, _ one: String, _ few: String, _ many: String) -> String {
    let m10 = n % 10, m100 = n % 100
    if m10 == 1 && m100 != 11 { return one }
    if (2...4).contains(m10) && !(12...14).contains(m100) { return few }
    return many
}

func ago(_ d: Date) -> String {
    let s = Int(Date().timeIntervalSince(d))
    if s < 45 { return "только что" }
    if s < 3600 { return "\(max(1, s / 60)) мин назад" }
    if s < 86_400 { return "\(s / 3600) ч назад" }
    let f = DateFormatter()
    f.locale = Locale(identifier: "ru_RU")
    f.dateFormat = "d MMM"
    return f.string(from: d)
}

// MARK: - the menu

/// What is unfolded / being typed in the menu. (An object rather than @State: with the Command Line Tools
/// alone the @State macro of recent SDKs cannot be expanded.)
final class MenuUI: ObservableObject {
    @Published var expanded: Set<String>
    @Published var adding: Bool
    @Published var newSite = ""
    init(expanded: Set<String>, adding: Bool) {
        self.expanded = expanded
        self.adding = adding
    }
}

struct MenuView: View {
    @EnvironmentObject var m: Model
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @StateObject private var ui: MenuUI
    @FocusState private var addFocused: Bool

    init(expanded: Set<String> = [], adding: Bool = false) {
        _ui = StateObject(wrappedValue: MenuUI(expanded: expanded, adding: adding))
    }

    var body: some View {
        Group {
            switch m.stage {
            case .loading: loading
            case .notInstalled: onboarding
            default: main
            }
        }
        .padding(16)
        .frame(width: 344)
        .onAppear { m.popoverOpened() }
        .onDisappear { m.popoverClosed() }
    }

    // ---- stages ----
    private var loading: some View {
        HStack(spacing: 8) {
            ProgressView().controlSize(.small)
            Text("Проверяю службу").foregroundStyle(.secondary)
            Spacer()
        }
    }

    private var onboarding: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack(spacing: 12) {
                Image(systemName: "shield.lefthalf.filled").font(.largeTitle).foregroundStyle(.tint).accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Откройте заблокированные сайты").font(.headline)
                    Text("YouTube, Discord, Instagram и другие — без VPN. Адрес и скорость не меняются.")
                        .font(.subheadline).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
            }
            VStack(alignment: .leading, spacing: 8) {
                step(1, "Установите службу — Mac спросит пароль.")
                step(2, "Пропуск сам проверит, какие сайты открываются.")
                step(3, "Перезапустите браузер.")
            }
            if let b = m.busy { busyRow(b) }
            if let msg = m.message { notice(msg, error: m.messageIsError) { m.message = nil } }
            HStack {
                Button("Установить службу") { m.install() }
                    .buttonStyle(.borderedProminent).controlSize(.large).disabled(m.busy != nil)
                Spacer()
                moreMenu
            }
        }
    }

    private func step(_ n: Int, _ text: String) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Text("\(n).").monospacedDigit().foregroundStyle(.secondary)
            Text(text).fixedSize(horizontal: false, vertical: true)
        }
        .font(.callout)
    }

    private var main: some View {
        VStack(alignment: .leading, spacing: 16) {
            hero
            if let b = m.busy { busyRow(b) }
            notices
            if m.stage == .notResponding {
                repair
            } else {
                sitesSection
                if !m.appGroups.isEmpty { appsSection }
                if m.stage == .on && !m.recent.isEmpty { recentSection }
            }
            Divider()
            footer
        }
    }

    // ---- status at the top ----
    private var hero: some View {
        HStack(alignment: .center, spacing: 12) {
            Image(systemName: m.iconName)
                .font(.largeTitle)
                .foregroundStyle(heroTint)
                .frame(width: 40)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text(heroTitle).font(.headline)
                Text(heroSubtitle).font(.subheadline).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 8)
            if m.status?.manages_proxy == true {
                Toggle("Обход блокировок", isOn: Binding(get: { m.status?.enabled ?? false }, set: { m.setEnabled($0) }))
                    .toggleStyle(.switch).labelsHidden().disabled(m.busy != nil)
                    .help(m.status?.enabled == true ? "Выключить обход: сайты будут открываться как обычно" : "Включить обход блокировок")
            }
        }
    }

    private var heroTitle: String {
        switch m.stage {
        case .on: return "Пропуск включён"
        case .off: return "Пропуск выключен"
        default: return "Служба не отвечает"
        }
    }

    private var heroSubtitle: String {
        switch m.stage {
        case .on:
            if m.outage == .offline { return "Интернет не отвечает" }
            if m.outage == .providerBlock { return "Провайдер временно блокирует обход" }
            if m.strict { return "Провайдер усилил фильтр, работает запасной способ" }
            if !m.failingGroups.isEmpty { return "Часть сайтов не открывается" }
            if m.checking { return "Проверяю сайты" }
            return m.checkedAll ? "Все сайты открываются" : "Сайты из списка идут в обход блокировок"
        case .off: return "Заблокированные сайты недоступны"
        default: return "Обход сейчас не работает"
        }
    }

    private var heroTint: Color {
        switch m.stage {
        case .on: return m.failingGroups.isEmpty && m.calm ? .green : .orange
        case .off: return .secondary
        default: return .red
        }
    }

    private func busyRow(_ text: String) -> some View {
        HStack(spacing: 8) {
            ProgressView().controlSize(.small)
            Text(text).font(.callout).foregroundStyle(.secondary).monospacedDigit()
                .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 8)
            if m.picking {
                Button("Остановить") { m.stopPicking() }.controlSize(.small)
                    .help("Прервать подбор. Уже найденные настройки сохранятся, остальные не изменятся.")
            }
        }
    }

    // ---- things that need attention ----
    @ViewBuilder private var notices: some View {
        if m.needsUpdate {
            notice("Служба старее приложения (\(m.status?.version ?? "?") вместо \(m.bundledVersion)). Обновите её, чтобы всё работало как задумано.",
                   symbol: "arrow.down.circle.fill", tint: .accentColor, action: ("Обновить службу", { m.install() }))
        }
        if m.status?.raw_socket == false {
            notice("Службе не хватает прав, поэтому открывается только YouTube. Переустановка это исправит.",
                   symbol: "exclamationmark.triangle.fill", tint: .orange, action: ("Переустановить службу", { m.install() }))
        }
        if let cap = m.status?.capture, !cap.apps.isEmpty, !cap.error.isEmpty || cap.self_test == "FAILED" {
            notice("Не получается перехватывать программы (\(cap.apps.joined(separator: ", "))). Причина записана в журнале.",
                   symbol: "exclamationmark.triangle.fill", tint: .orange, action: ("Показать журнал", { m.openLog() }))
        }
        if m.strict && m.outage != .offline {
            let min = max(1, ((m.status?.strict_left ?? 0) + 59) / 60)
            notice("Провайдер на несколько минут усилил фильтр (осталось около \(min) мин). Пропуск сам перешёл на запасной способ: YouTube работает, а Discord, X и некоторые другие сайты могут открываться не полностью. Делать ничего не нужно.",
                   symbol: "clock.badge.exclamationmark.fill", tint: .orange, action: ("Проверить сейчас", { m.checkAll() }))
        } else if m.stage == .on && m.outage == .providerBlock && !m.picking {
            notice("Интернет работает, но ни одна группа сайтов не открывается. Так бывает несколько минут, когда фильтр провайдера блокирует обход целиком. Настройки менять не нужно — Пропуск сам проверяет раз в минуту.",
                   symbol: "clock.badge.exclamationmark.fill", tint: .orange, action: ("Проверить сейчас", { m.checkAll() }))
        }
        if m.stage == .on && m.outage == .offline && !m.picking {
            notice("Не отвечают ни заблокированные, ни обычные сайты. Проверьте подключение к сети — Пропуск здесь ни при чём.",
                   symbol: "wifi.exclamationmark", tint: .orange, action: ("Проверить сейчас", { m.checkAll() }))
        }
        if let msg = m.message { notice(msg, error: m.messageIsError) { m.message = nil } }
    }

    private func notice(_ text: String, error: Bool, dismiss: @escaping () -> Void) -> some View {
        notice(text, symbol: error ? "exclamationmark.triangle.fill" : "checkmark.circle.fill",
               tint: error ? .orange : .green, dismiss: dismiss)
    }

    private func notice(_ text: String, symbol: String, tint: Color,
                        action: (String, () -> Void)? = nil, dismiss: (() -> Void)? = nil) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Image(systemName: symbol).foregroundStyle(tint).accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 8) {
                Text(text).font(.callout).fixedSize(horizontal: false, vertical: true)
                if let a = action { Button(a.0, action: a.1).disabled(m.busy != nil || m.checking) }
            }
            Spacer(minLength: 0)
            if let d = dismiss {
                Button(action: d) { Image(systemName: "xmark").font(.caption.weight(.semibold)) }
                    .buttonStyle(.plain).foregroundStyle(.secondary)
                    .accessibilityLabel("Скрыть сообщение").help("Скрыть")
            }
        }
        .padding(12)
        .background(RoundedRectangle(cornerRadius: 8, style: .continuous).fill(tint.opacity(0.12)))
    }

    private var repair: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Обычно помогает переустановка: список сайтов и настройки сохранятся.")
                .font(.callout).fixedSize(horizontal: false, vertical: true)
            Button("Переустановить службу") { m.install() }
                .buttonStyle(.borderedProminent).disabled(m.busy != nil)
        }
    }

    // ---- sites ----
    private func sectionHeader<T: View>(_ title: String, @ViewBuilder trailing: () -> T) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Text(title).font(.subheadline.weight(.semibold)).foregroundStyle(.secondary)
            Spacer()
            trailing()
        }
    }

    private var sitesSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            sectionHeader("Сайты") {
                if m.stage == .on {
                    if m.checking {
                        Text("Проверяю").font(.caption).foregroundStyle(.secondary)
                    } else {
                        if let t = m.lastCheck { Text("Проверено \(ago(t))").font(.caption).foregroundStyle(.secondary) }
                        Button { m.checkAll() } label: { Image(systemName: "arrow.clockwise") }
                            .buttonStyle(.borderless).disabled(m.busy != nil)
                            .accessibilityLabel("Проверить сайты").help("Проверить сейчас")
                    }
                }
            }
            ForEach(m.siteGroups) { groupRow($0) }
            if m.siteGroups.isEmpty {
                Text("Список сайтов пуст. Добавьте первый сайт.").font(.callout).foregroundStyle(.secondary)
            }
            addSite
        }
    }

    private func toggle(_ id: String) {
        let change = { if self.ui.expanded.contains(id) { self.ui.expanded.remove(id) } else { self.ui.expanded.insert(id) } }
        if reduceMotion { change() } else { withAnimation(.easeOut(duration: 0.18)) { change() } }
    }

    private func groupRow(_ g: SiteGroup) -> some View {
        let open = ui.expanded.contains(g.id)
        let failed = m.stage == .on ? (m.checks[g.id]?.failed ?? []) : []
        return VStack(alignment: .leading, spacing: 4) {
            Button { toggle(g.id) } label: {
                HStack(spacing: 8) {
                    Image(systemName: g.symbol).foregroundStyle(.secondary).frame(width: 20).accessibilityHidden(true)
                    Text(g.title).lineLimit(2).multilineTextAlignment(.leading).fixedSize(horizontal: false, vertical: true)
                    if g.isCustom { Text("\(g.domains.count)").foregroundStyle(.secondary).monospacedDigit() }
                    Spacer(minLength: 8)
                    siteStatus(g).fixedSize()
                    Image(systemName: "chevron.right").font(.caption.weight(.semibold)).foregroundStyle(.tertiary)
                        .rotationEffect(.degrees(open ? 90 : 0)).accessibilityHidden(true)
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityHint(open ? "Свернуть список сайтов группы" : "Показать сайты группы")
            if !failed.isEmpty && !open && m.calm {
                HStack(alignment: .firstTextBaseline, spacing: 8) {
                    Text("Не открылись: \(failed.map { $0.label }.joined(separator: ", "))")
                        .font(.caption).foregroundStyle(.secondary).lineLimit(2)
                    Spacer(minLength: 0)
                    if !g.tunnel && m.calm {
                        Button("Подобрать") { m.pick(only: g.id) }
                            .buttonStyle(.link).font(.caption).disabled(m.busy != nil || m.checking)
                            .help("Перебрать способы обхода для этой группы и запомнить рабочий")
                    }
                }
                .padding(.leading, 28)
            }
            if open { groupDetails(g, failed: failed).padding(.leading, 28).padding(.top, 2) }
        }
    }

    @ViewBuilder private func siteStatus(_ g: SiteGroup) -> some View {
        if m.stage == .on {
            switch m.checks[g.id] ?? .unknown {
            case .unknown:
                Text(g.probes.isEmpty ? "Пусто" : "Не проверено").font(.callout).foregroundStyle(.tertiary)
            case .running:
                ProgressView().controlSize(.small).accessibilityLabel("Проверяю")
            case .done(let r):
                let bad = r.filter { !$0.ok }.count
                if bad == 0 {
                    status("Открывается", "checkmark.circle.fill", .green)
                } else if bad < r.count {
                    status("Частично", "exclamationmark.triangle.fill", .orange)
                } else {
                    status("Не открывается", "xmark.octagon.fill", .red)
                }
            }
        }
    }

    /// Status is never shown by colour alone: a symbol plus words.
    private func status(_ text: String, _ symbol: String, _ tint: Color) -> some View {
        HStack(spacing: 4) {
            Image(systemName: symbol).foregroundStyle(tint).accessibilityHidden(true)
            Text(text).foregroundStyle(.secondary)
        }
        .font(.callout)
    }

    private func groupDetails(_ g: SiteGroup, failed: [ProbeResult]) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            if g.isCustom {
                ForEach(g.domains) { d in
                    HStack(spacing: 8) {
                        Text(d.name).font(.callout).lineLimit(1).truncationMode(.middle)
                        Spacer(minLength: 8)
                        Button { m.removeSite(d, from: g) } label: { Image(systemName: "minus.circle") }
                            .buttonStyle(.borderless).foregroundStyle(.secondary)
                            .accessibilityLabel("Убрать \(d.name) из списка").help("Убрать из списка")
                    }
                }
            } else {
                Text(g.domains.map { $0.name }.joined(separator: ", "))
                    .font(.caption).foregroundStyle(.secondary).lineLimit(4).fixedSize(horizontal: false, vertical: true)
            }
            if !failed.isEmpty {
                Text("Не открылись: \(failed.map { $0.label }.joined(separator: ", "))")
                    .font(.caption).fixedSize(horizontal: false, vertical: true)
            }
            if m.stage == .on && !g.probes.isEmpty && !g.tunnel {
                HStack(spacing: 12) {
                    Button("Проверить группу") { m.checkGroup(g.id) }
                    Button("Подобрать настройки для неё") { m.pick(only: g.id) }
                        .help("Если группа не открывается: перебирает способы обхода и запоминает рабочий. Работающие настройки не трогает.")
                }
                .buttonStyle(.link).font(.caption).disabled(m.busy != nil || m.checking)
            }
        }
    }

    private func submitSite() {
        let text = ui.newSite.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !text.isEmpty else { return }
        m.addSite(text)
        if normalizedHost(text) != nil {
            ui.newSite = ""
            ui.adding = false
            ui.expanded.insert(SiteGroup.customID)
        }
    }

    @ViewBuilder private var addSite: some View {
        if ui.adding {
            HStack(spacing: 8) {
                TextField("Адрес сайта", text: $ui.newSite, prompt: Text("example.com"))
                    .textFieldStyle(.roundedBorder).focused($addFocused)
                    .onSubmit(submitSite)
                    .onExitCommand { ui.adding = false; ui.newSite = "" }
                Button("Добавить", action: submitSite)
                    .disabled(ui.newSite.trimmingCharacters(in: .whitespaces).isEmpty || m.busy != nil)
            }
            .padding(.top, 4)
            .onAppear { addFocused = true }
        } else {
            Button { ui.adding = true } label: { Label("Добавить сайт", systemImage: "plus") }
                .buttonStyle(.link).padding(.top, 4)
                .help("Добавить свой сайт в обход — достаточно адреса, например example.com")
        }
    }

    // ---- programs captured at the system level ----
    private var appsSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            sectionHeader("Программы") { EmptyView() }
            ForEach(m.appGroups) { appRow($0) }
        }
    }

    private func appRow(_ g: SiteGroup) -> some View {
        let cap = m.status?.capture
        let running = cap?.running.contains(g.app ?? "") ?? false
        let failed = m.stage == .on ? (m.checks[g.id]?.failed ?? []) : []
        let live = cap?.live ?? 0
        return VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 8) {
                Image(systemName: g.symbol).foregroundStyle(.secondary).frame(width: 20).accessibilityHidden(true)
                Text(g.title).lineLimit(1)
                Spacer(minLength: 8)
                if m.stage == .on {
                    if cap?.active != true && running {
                        status("Перехват выключен", "exclamationmark.triangle.fill", .orange)
                    } else if !failed.isEmpty {
                        status("Серверы не отвечают", "xmark.octagon.fill", .red)
                    } else if running {
                        status("Работает через Пропуск", "checkmark.circle.fill", .green)
                    } else {
                        Text("Не запущена").font(.callout).foregroundStyle(.tertiary)
                    }
                }
            }
            Group {
                if m.stage != .on {
                    Text("Пока Пропуск выключен, программа выходит в сеть напрямую.")
                } else if running && live > 0 {
                    Text("Сейчас через Пропуск: \(live) \(plural(live, "соединение", "соединения", "соединений")).").monospacedDigit()
                } else if running {
                    Text("Пропуск следит за её соединениями — другие программы для этого не нужны.")
                } else {
                    Text("Пропуск подключится сам, когда вы её откроете.")
                }
            }
            .font(.caption).foregroundStyle(.secondary).padding(.leading, 28)
            .fixedSize(horizontal: false, vertical: true)
        }
        .accessibilityElement(children: .combine)
    }

    // ---- what went through lately ----
    private var recentSection: some View {
        VStack(alignment: .leading, spacing: 6) {
            sectionHeader("Недавно через Пропуск") { EmptyView() }
            ForEach(m.recent) { r in
                HStack(spacing: 8) {
                    Image(systemName: r.ok ? "checkmark.circle" : "xmark.circle")
                        .foregroundStyle(r.ok ? Color.green : Color.red).frame(width: 20)
                        .accessibilityLabel(r.ok ? "Открылся" : "Не открылся")
                    Text(r.host).lineLimit(1).truncationMode(.middle)
                    if let a = r.app {
                        Text(m.appGroups.first { $0.app == a }?.title ?? a).foregroundStyle(.tertiary).lineLimit(1)
                    }
                    Spacer(minLength: 8)
                    Text(ago(r.when)).foregroundStyle(.secondary).monospacedDigit()
                }
                .font(.callout)
            }
        }
    }

    // ---- bottom ----
    private var footer: some View {
        HStack(spacing: 8) {
            if m.stage == .on {
                let pickButton = Button("Подобрать настройки") { m.pick() }
                    .disabled(m.busy != nil || m.checking)
                    .help("Если что-то не открывается: Пропуск проверит каждую группу и для неработающих переберёт способы обхода. То, что работает, не меняется.")
                if m.failingGroups.isEmpty || !m.calm { pickButton } else { pickButton.buttonStyle(.borderedProminent) }
            }
            Spacer()
            Text("Версия \(appVersion)").font(.caption).foregroundStyle(.tertiary).monospacedDigit()
            moreMenu
        }
    }

    private var moreMenu: some View {
        Menu {
            Toggle("Показывать значок при входе в систему", isOn: Binding(get: { m.launchAtLogin }, set: { m.toggleLaunchAtLogin($0) }))
            Divider()
            if m.installed {
                Button("Открыть список сайтов в редакторе") { m.openHostlist() }
                Button("Показать журнал") { m.openLog() }
            }
            Button("Справка на GitHub") { m.openHelp() }
            if m.installed {
                Divider()
                Button("Переустановить службу") { m.install() }.disabled(m.busy != nil)
                Button("Удалить службу…", role: .destructive) { m.uninstall() }.disabled(m.busy != nil)
            }
            Divider()
            Button("Выйти из Пропуска") { NSApp.terminate(nil) }
        } label: {
            Image(systemName: "ellipsis.circle")
        }
        .menuStyle(.borderlessButton).menuIndicator(.hidden).fixedSize()
        .accessibilityLabel("Ещё").help("Настройки, журнал, удаление службы")
    }
}

// MARK: - snapshot of the menu (developer aid)

enum Snapshot {
    @MainActor static func render(state: String, to path: String, dark: Bool, expanded: Bool) {
        let app = NSApplication.shared
        app.setActivationPolicy(.prohibited)
        let model = Model(preview: state)
        let view = MenuView(expanded: expanded ? [SiteGroup.customID, "meta"] : [], adding: expanded)
            .environmentObject(model)
            .background(Color(nsColor: .windowBackgroundColor))
        let host = NSHostingView(rootView: view)
        let appearance = NSAppearance(named: dark ? .darkAqua : .aqua)
        host.appearance = appearance
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 344, height: 600), styleMask: [.borderless],
                              backing: .buffered, defer: false)
        window.appearance = appearance
        window.contentView = host
        host.layoutSubtreeIfNeeded()
        let size = host.fittingSize
        window.setContentSize(size)
        host.frame = NSRect(origin: .zero, size: size)
        RunLoop.main.run(until: Date().addingTimeInterval(0.4))
        host.layoutSubtreeIfNeeded()
        guard let rep = host.bitmapImageRepForCachingDisplay(in: host.bounds) else { return }
        host.cacheDisplay(in: host.bounds, to: rep)
        try? rep.representation(using: .png, properties: [:])?.write(to: URL(fileURLWithPath: path))
    }
}
