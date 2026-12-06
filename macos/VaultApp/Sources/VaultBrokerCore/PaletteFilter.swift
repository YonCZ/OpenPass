import VaultProtocol

public enum PaletteFilter {
    public static func records(_ metadata: [VaultMetadata], query: String) -> [VaultMetadata] {
        let records = metadata.sorted {
            let project = $0.project.localizedCaseInsensitiveCompare($1.project)
            if project != .orderedSame { return project == .orderedAscending }
            return $0.key.localizedCaseInsensitiveCompare($1.key) == .orderedAscending
        }
        guard !query.isEmpty else { return records }
        return records.filter { record in
            record.project.localizedCaseInsensitiveContains(query) ||
                record.key.localizedCaseInsensitiveContains(query) ||
                (record.url?.localizedCaseInsensitiveContains(query) ?? false)
        }
    }
}
