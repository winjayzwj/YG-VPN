import Foundation

/// One identity per policy launch or preview. Copies in panel state share the
/// same read and search index.
struct YGRuleSnapshot: Identifiable, Equatable, Sendable {
    enum Action: String, Decodable, CaseIterable, Sendable {
        case proxy = "YG", direct = "DIRECT", reject = "REJECT", drop = "REJECT-DROP"
        case pass = "PASS", passRule = "PASS-RULE"

        var title: String {
            switch self {
            case .proxy: return "YG 代理"
            case .direct: return "直连"
            case .reject: return "拒绝"
            case .drop: return "丢弃"
            case .pass: return "PASS"
            case .passRule: return "PASS-RULE"
            }
        }
    }

    struct Rule: Identifiable, Sendable {
        let id: Int
        let kind: String
        let condition: String
        let action: Action
        let searchText: String
    }

    let id = UUID()
    let source: String
    let ruleCount: Int
    let aiEnabled: Bool? // nil for a preview
    let rules: Task<[Rule], Error>

    static func == (lhs: Self, rhs: Self) -> Bool { lhs.id == rhs.id }

    init(source: String, aiEnabled: Bool?, rules list: [Rule]) {
        self.source = source
        self.ruleCount = list.count
        self.aiEnabled = aiEnabled
        self.rules = Task { list }
    }
}
