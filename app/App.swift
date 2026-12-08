import AppKit
import SwiftUI

@main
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

struct MenuView: View {
    @EnvironmentObject var m: Model

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            header
            Divider()
            if !m.installed {
                notInstalled
            } else if m.status == nil {
                notRunning
            } else {
                running
            }
            if let b = m.busy {
                HStack(spacing: 6) {
                    ProgressView().controlSize(.small)
                    Text(b).font(.callout).foregroundStyle(.secondary)
                }
            }
            if let msg = m.message {
                Text(msg).font(.callout).fixedSize(horizontal: false, vertical: true)
            }
            Divider()
            footer
        }
        .padding(14)
        .frame(width: 330)
    }

    private var header: some View {
        HStack {
            Image(systemName: m.iconName).font(.title2)
                .foregroundStyle(m.status?.enabled == true ? .green : .secondary)
            VStack(alignment: .leading, spacing: 2) {
                Text("Пропуск").font(.headline)
                Text(subtitle).font(.caption).foregroundStyle(.secondary)
            }
            Spacer()
        }
    }

    private var subtitle: String {
        guard let s = m.status else { return m.installed ? "служба не отвечает" : "служба не установлена" }
        let state = s.enabled ? "включён" : "выключен"
        return "\(state) · соединений \(s.connections), с обходом \(s.desync)"
    }

    private var notInstalled: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Чтобы Пропуск работал, нужна служба: она запускается вместе с Mac и пропускает выбранные сайты в обход блокировок. Установка один раз спросит пароль.")
                .font(.callout).fixedSize(horizontal: false, vertical: true)
            Button("Установить службу") { m.install() }
                .buttonStyle(.borderedProminent)
                .disabled(m.busy != nil)
        }
    }

    private var notRunning: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Служба установлена, но не отвечает. Переустановка обычно помогает.")
                .font(.callout).fixedSize(horizontal: false, vertical: true)
            Button("Переустановить службу") { m.install() }.disabled(m.busy != nil)
        }
    }

    private var running: some View {
        VStack(alignment: .leading, spacing: 10) {
            Toggle(isOn: Binding(get: { m.status?.enabled ?? false }, set: { m.setEnabled($0) })) {
                Text("Обход блокировок включён").font(.body.weight(.medium))
            }
            .toggleStyle(.switch)
            .disabled(m.busy != nil || m.status?.manages_proxy != true)

            if m.status?.raw_socket == false {
                Label("Нет прав на фейк-пакеты — работает только YouTube.", systemImage: "exclamationmark.triangle")
                    .font(.caption).foregroundStyle(.orange)
            }
            if m.needsUpdate {
                Button("Обновить службу до \(m.bundledVersion)") { m.install() }.disabled(m.busy != nil)
            }
            if let cap = m.status?.capture, !cap.apps.isEmpty {
                captureLine(cap)
            }

            VStack(alignment: .leading, spacing: 5) {
                ForEach(m.groups) { g in
                    HStack {
                        Text(g.title)
                        Spacer()
                        stateView(m.checks[g.id] ?? .unknown)
                    }
                    .font(.callout)
                }
            }
            HStack {
                Button("Проверить") { m.checkAll() }
                Button("Подобрать настройки") { m.pickAll() }
                    .help("Перебирает способы обхода для каждой группы сайтов и запоминает рабочий. Занимает 1–3 минуты.")
            }
            .disabled(m.busy != nil)
        }
    }

    /// Programs that ignore the system proxy and are captured at the system level.
    @ViewBuilder private func captureLine(_ cap: CaptureStatus) -> some View {
        let names = cap.apps.joined(separator: ", ")
        if !cap.error.isEmpty || cap.self_test == "FAILED" {
            Label("Перехват программ (\(names)) не работает — см. журнал.", systemImage: "exclamationmark.triangle")
                .font(.caption).foregroundStyle(.orange)
        } else if cap.active {
            Label(cap.running.isEmpty ? "Перехват программ готов: \(names)" : "Перехватываю: \(cap.running.joined(separator: ", "))",
                  systemImage: "arrow.triangle.merge")
                .font(.caption).foregroundStyle(.secondary)
        }
    }

    @ViewBuilder private func stateView(_ s: CheckState) -> some View {
        switch s {
        case .unknown: Text("—").foregroundStyle(.secondary)
        case .running: ProgressView().controlSize(.mini)
        case let .ok(a, b): Label("\(a)/\(b)", systemImage: "checkmark.circle.fill").foregroundStyle(.green)
        case let .fail(a, b): Label("\(a)/\(b)", systemImage: "xmark.circle.fill").foregroundStyle(a > 0 ? .orange : .red)
        }
    }

    private var footer: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Button("Список сайтов…") { m.openHostlist() }.disabled(!m.installed)
                Button("Журнал…") { m.openLog() }.disabled(!m.installed)
            }
            .buttonStyle(.link)
            Toggle("Показывать значок при входе в систему", isOn: Binding(get: { m.launchAtLogin }, set: { m.toggleLaunchAtLogin($0) }))
                .toggleStyle(.checkbox).font(.callout)
            HStack {
                if m.installed {
                    Button("Удалить службу…") { m.uninstall() }.buttonStyle(.link).foregroundStyle(.red)
                        .disabled(m.busy != nil)
                }
                Spacer()
                Button("Выйти") { NSApp.terminate(nil) }.buttonStyle(.link)
            }
            Text("Служба работает и без этого значка.").font(.caption2).foregroundStyle(.secondary)
        }
    }
}
