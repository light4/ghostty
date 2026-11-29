import CryptoKit
import Foundation
import Testing
@testable import Ghostty

struct ProgramResumeTests {
    typealias Resume = Ghostty.ProgramResume

    static let token = "dummy-token-replace-me"
    static let now = Date(timeIntervalSince1970: 1_795_543_200)

    /// Signs a body the way a program does: SHA-256 of body, ":", token.
    static func sign(_ body: String, token: String = token) -> String {
        let mac = SHA256.hash(data: Data("\(body):\(token)".utf8)).map { String(format: "%02x", $0) }.joined()
        return "\(body):mac=\(mac)"
    }

    static func b64(_ text: String) -> String { Data(text.utf8).base64EncodedString() }

    static func parse(_ body: String, now: Date = now) -> Resume.Outcome {
        Resume.parse(body, token: token, now: now)
    }

    @Test func tokenIsLongRandomBase64URL() {
        let token = Resume.makeToken()
        #expect((22...64).contains(token.count))
        #expect(token.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-" || $0 == "_") })
        #expect(token != Resume.makeToken())
    }

    @Test func acceptsCommandWithCwd() {
        let argv = ["pi", "--session", "1f0c", "-t", "read,grep"].map(Self.b64).joined(separator: ",")
        let body = Self.sign("pid=74877:time=1795543200:argv=\(argv):cwd=\(Self.b64("/tmp/project"))")
        #expect(Self.parse(body) == .accepted(.command(
            pid: 74877, time: 1_795_543_200,
            argv: ["pi", "--session", "1f0c", "-t", "read,grep"], cwd: "/tmp/project")))
    }

    @Test func acceptsClearAndIgnoresUnknownKeys() {
        let body = Self.sign("pid=74877:time=1795543200:clear=1:future=x")
        #expect(Self.parse(body) == .accepted(.clear(pid: 74877, time: 1_795_543_200)))
    }

    @Test func acceptsUnpaddedBase64AndEmptyLaterArguments() {
        // "pi" is "cGk=" padded; an empty element is an empty argument.
        let body = Self.sign("pid=1:time=1795543200:argv=cGk,")
        #expect(Self.parse(body) == .accepted(.command(pid: 1, time: 1_795_543_200, argv: ["pi", ""], cwd: nil)))
    }

    @Test func ignoresWrongMacOrToken() {
        let body = Self.sign("pid=1:time=1795543200:clear=1", token: "another-token-another-token")
        #expect(Self.parse(body) == .ignored)
        #expect(Self.parse("pid=1:time=1795543200:clear=1") == .ignored)
        #expect(Self.parse("pid=1:time=1795543200:clear=1:mac=" + String(repeating: "0", count: 64)) == .ignored)
    }

    @Test func ignoresReportsOutsideTheTimeWindow() {
        let body = Self.sign("pid=1:time=1795543200:clear=1")
        #expect(Self.parse(body, now: Self.now.addingTimeInterval(61)) == .ignored)
        #expect(Self.parse(body, now: Self.now.addingTimeInterval(-61)) == .ignored)
        #expect(Self.parse(body, now: Self.now.addingTimeInterval(60)) != .ignored)
    }

    @Test(arguments: [
        // Both or neither of argv and clear.
        "pid=7:time=1795543200",
        "pid=7:time=1795543200:clear=1:argv=cGk=",
        "pid=7:time=1795543200:clear=2",
        // Malformed pairs, repeated keys, bad characters.
        "pid=7:time=1795543200:clear=1:clear=1",
        "pid=7:time=1795543200:clear=1:nokey",
        "pid=7:time=1795543200:clear=1:Bad=1",
        "pid=7:time=1795543200:clear=1:x=a;b",
        // A key the terminal does not implement is needed.
        "pid=7:time=1795543200:clear=1:need=future",
        // argv[0] must be a bare name not starting with "-", or absolute.
        "pid=7:time=1795543200:argv=",
        "pid=7:time=1795543200:argv=LXg=",
        "pid=7:time=1795543200:argv=YmluL3Bp",
        // Wrong padding, invalid base64, or a control character.
        "pid=7:time=1795543200:argv=cGk==",
        "pid=7:time=1795543200:argv=c",
        "pid=7:time=1795543200:argv=cGkKbHM=",
        // cwd must be absolute.
        "pid=7:time=1795543200:argv=cGk=:cwd=dG1w",
    ])
    func rejectsInvalidReportsOfTheOwner(_ body: String) {
        #expect(Self.parse(Self.sign(body)) == .rejected(pid: 7))
    }

    @Test func rejectsWithoutAUsablePid() {
        #expect(Self.parse(Self.sign("time=1795543200:clear=1")) == .rejected(pid: nil))
        #expect(Self.parse(Self.sign("pid=0:time=1795543200:clear=1")) == .rejected(pid: nil))
        #expect(Self.parse(Self.sign("pid=99999999999:time=1795543200:clear=1")) == .rejected(pid: nil))
    }

    @Test func rejectsTooManyArguments() {
        let argv = Array(repeating: Self.b64("pi"), count: Resume.maxArgvElements + 1).joined(separator: ",")
        #expect(Self.parse(Self.sign("pid=7:time=1795543200:argv=\(argv)")) == .rejected(pid: 7))
    }

    @Test func shellInputQuotesEveryArgument() {
        let owner = Resume.Owner(pid: 1, startTime: 1)
        let record = Ghostty.ProgramResumeRecord(
            argv: ["pi", "--session", "1f0c", "--system-prompt", "it's $(reboot); ls"],
            cwd: "/tmp", owner: owner, time: 1)
        #expect(record.shellInput == #"command pi --session 1f0c --system-prompt 'it'"'"'s $(reboot); ls'"#)
        #expect(record.forkShellInput == #"command pi --fork 1f0c --system-prompt 'it'"'"'s $(reboot); ls'"#)
    }

    @Test func onlyPiSessionsFork() {
        let owner = Resume.Owner(pid: 1, startTime: 1)
        #expect(Ghostty.ProgramResumeRecord(argv: ["pi"], cwd: nil, owner: owner, time: 1).forkShellInput == nil)
        #expect(Ghostty.ProgramResumeRecord(
            argv: ["nvim", "--session", "x"], cwd: nil, owner: owner, time: 1).forkShellInput == nil)
    }
}
