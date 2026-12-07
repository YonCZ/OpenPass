import SwiftUI
import VaultBrokerCore
import VaultCoreFFI
import VaultProtocol

private let ink = Color(red: 11 / 255, green: 14 / 255, blue: 19 / 255)
private let bone = Color(red: 241 / 255, green: 235 / 255, blue: 223 / 255)
private let brass = Color(red: 224 / 255, green: 172 / 255, blue: 72 / 255)
private let interfaceImageBundle: Bundle = {
    #if SWIFT_PACKAGE
    return .module
    #else
    return .main
    #endif
}()

@main
struct OpenPassApp: App {
    @StateObject private var model: OpenPassModel

    init() {
        let model = OpenPassModel()
        _model = StateObject(wrappedValue: model)
        model.start()
    }

    var body: some Scene {
        MenuBarExtra {
            OpenPassMenuView(model: model)
                .onAppear { model.start() }
        } label: {
            Image("OpenPassKeyway", bundle: interfaceImageBundle)
                .resizable()
                .aspectRatio(contentMode: .fit)
                .frame(width: 18, height: 18)
                .accessibilityLabel("OpenPass")
        }
        .menuBarExtraStyle(.window)
    }
}

struct OpenPassMenuView: View {
    @ObservedObject var model: OpenPassModel

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 10) {
                Image("OpenPassKeyway", bundle: interfaceImageBundle)
                    .resizable()
                    .frame(width: 28, height: 28)
                Image("OpenPassWordmark", bundle: interfaceImageBundle)
                    .resizable()
                    .aspectRatio(contentMode: .fit)
                    .frame(width: 110, height: 32)
                Spacer()
                Button("Lock", systemImage: "lock.fill") { model.lock() }
                    .labelStyle(.iconOnly)
                    .accessibilityLabel("Lock vault")
            }

            TextField("Project, name, or URL", text: $model.query)
                .textFieldStyle(.roundedBorder)
                .accessibilityLabel("Search records by project, name, or URL")

            content
                .frame(maxWidth: .infinity, minHeight: 180, maxHeight: 300)

            HStack {
                Text(model.actionMessage)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(2)
                Spacer()
                Button("Refresh") { model.refresh() }
                    .accessibilityLabel("Refresh records")
            }
        }
        .padding(16)
        .frame(width: 360)
        .background(ink)
        .foregroundStyle(bone)
        .tint(brass)
        .sheet(item: $model.pendingGrant, onDismiss: model.dismissGrant) { request in
            GrantApprovalView(model: model, request: request)
        }
    }

    @ViewBuilder
    private var content: some View {
        switch model.phase {
        case .loading:
            StatusView(title: "Loading records", detail: "Reading record metadata.", showsProgress: true)
        case .locked:
            StatusView(title: "Vault locked", detail: "A configured vault provider is required to unlock records.")
        case .empty:
            StatusView(title: "No records", detail: "This vault has no records to show.")
        case .error:
            VStack(spacing: 12) {
                StatusView(title: "Records unavailable", detail: "The vault could not provide palette metadata.")
                Button("Try again") { model.refresh() }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        case .ready:
            if model.visibleRecords.isEmpty {
                StatusView(title: "No matches", detail: "Try another project, record name, or URL.")
            } else {
                ScrollView {
                    LazyVStack(spacing: 8) {
                        ForEach(model.visibleRecords, id: \.id) { record in
                            RecordRow(record: record)
                        }
                    }
                }
            }
        }
    }
}

private struct RecordRow: View {
    let record: VaultMetadata

    var body: some View {
        HStack(spacing: 10) {
            VStack(alignment: .leading, spacing: 3) {
                Text(record.key)
                    .font(.headline)
                    .lineLimit(1)
                    .truncationMode(.middle)
                Text(record.project)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                if let url = record.url, !url.isEmpty {
                    Text(url)
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
            }
        }
        .padding(10)
        .background(bone.opacity(0.06), in: RoundedRectangle(cornerRadius: 8))
    }
}

private struct StatusView: View {
    let title: String
    let detail: String
    var showsProgress = false

    var body: some View {
        VStack(spacing: 10) {
            if showsProgress { ProgressView() }
            Text(title).font(.headline)
            Text(detail)
                .font(.caption)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .accessibilityElement(children: .combine)
    }
}

private struct GrantApprovalView: View {
    @ObservedObject var model: OpenPassModel
    let request: VaultGrantRequest

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            Text(title)
                .font(.title2.bold())
            VStack(alignment: .leading, spacing: 8) {
                LabeledContent("Project", value: request.project)
                if request.capability.records.count == 1 {
                    LabeledContent("Record", value: request.capability.records[0])
                } else if !request.capability.records.isEmpty {
                    LabeledContent("Records", value: request.capability.records.joined(separator: ", "))
                }
                if let service = request.service {
                    LabeledContent("Service", value: service)
                }
                if case .agentRequest(let plan) = request.capability {
                    LabeledContent("Origin", value: plan.origin)
                    LabeledContent("Path", value: plan.target)
                    LabeledContent("Method", value: plan.method)
                }
                LabeledContent("Client", value: request.role == .mcp ? "MCP agent" : "Command line")
            }
            if !request.capability.isOneShot {
                Picker("Access duration", selection: $model.selectedDuration) {
                    ForEach(durations, id: \.self) { duration in
                        Text(duration.label).tag(duration)
                    }
                }
            }
            Text(detail)
                .font(.caption)
                .foregroundStyle(.secondary)
            HStack {
                Button("Deny", role: .cancel) { model.denyGrant() }
                Spacer()
                Button("Approve") { model.approveGrant() }
                    .keyboardShortcut(.defaultAction)
            }
        }
        .padding(24)
        .frame(width: 420)
        .background(ink)
        .foregroundStyle(bone)
        .tint(brass)
        .accessibilityElement(children: .contain)
    }

    private var title: String {
        switch request.capability {
        case .metadataSearch: "Allow metadata search"
        case .agentRequest: "Allow one HTTP request"
        case .credentialUse: "Allow command-line access"
        }
    }

    private var detail: String {
        switch request.capability {
        case .metadataSearch:
            "Metadata search returns only project, record name, and kind. It does not return secrets."
        case .agentRequest:
            "Approval allows exactly this request once on the current MCP connection. It expires after one minute."
        case .credentialUse:
            "Approval applies only to this record and the current command-line connection."
        }
    }

    private var durations: [VaultGrantDuration] {
        VaultGrantDuration.allCases.filter { $0.rawValue <= request.capability.maximumDuration.rawValue }
    }
}

private extension VaultGrantDuration {
    var label: String {
        switch self {
        case .oneMinute: "1 minute"
        case .fiveMinutes: "5 minutes"
        case .fifteenMinutes: "15 minutes"
        }
    }
}
