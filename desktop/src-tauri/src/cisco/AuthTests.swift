// Standalone, with auth.swift. No Keychain access or network requests.
@main
enum AuthTests {
    struct Candidate: Identifiable {
        let id: String
        let reference: Int
    }

    static func main() {
        let id = String(repeating: "a", count: 64)
        let other = Candidate(id: String(id.dropLast()) + "b", reference: 0)
        let copies = (1...4).map { Candidate(id: id, reference: $0) }
        let candidates = [other] + copies
        precondition(savedIdentity(id, in: candidates)?.reference == 1)
        precondition(savedIdentity(id, in: [other, copies[3]])?.reference == 4)
        precondition(savedIdentity(other.id, in: candidates)?.reference == 0)
        precondition(savedIdentity(id, in: [other]) == nil)
        precondition(savedIdentity(String(id.prefix(16)), in: candidates) == nil)
    }
}
