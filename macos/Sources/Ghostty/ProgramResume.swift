import CryptoKit
import Darwin
import Foundation

extension Ghostty {
    /// The Program Resume Protocol (OSC 7577): a program tells the terminal the
    /// command that brings it back after the terminal restarts.
    /// https://www.superlogical.com/rex/docs/build/program-resume
    ///
    /// Each surface gets a fresh random token in `OSC7577_TOKEN`. libghostty
    /// forwards report bodies unverified; this type verifies the mac with that
    /// token, checks the time, and parses the body strictly.
    enum ProgramResume {
        static let tokenKey = "OSC7577_TOKEN"

        /// Reports whose time differs from ours by more than this are ignored.
        static let timeWindow: Int64 = 60

        /// Limits on a report the terminal is willing to keep.
        static let maxArgvElements = 64
        static let maxDecodedBytes = 4096

        /// Keys this implementation understands. `need` may only name these.
        private static let implementedKeys: Set<String> = ["pid", "time", "mac", "argv", "cwd", "clear", "need"]

        /// A new token: 32 random bytes as unpadded base64url, 43 characters
        /// of `[A-Za-z0-9_-]`.
        static func makeToken() -> String {
            var bytes = [UInt8](repeating: 0, count: 32)
            guard SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) == errSecSuccess else {
                // Never fall back to a guessable token.
                return SymmetricKey(size: .bits256).withUnsafeBytes { base64URL(Data($0)) }
            }
            return base64URL(Data(bytes))
        }

        private static func base64URL(_ data: Data) -> String {
            data.base64EncodedString()
                .replacingOccurrences(of: "+", with: "-")
                .replacingOccurrences(of: "/", with: "_")
                .replacingOccurrences(of: "=", with: "")
        }

        /// A verified report.
        enum Report: Equatable {
            case command(pid: Int32, time: Int64, argv: [String], cwd: String?)
            case clear(pid: Int32, time: Int64)

            var pid: Int32 {
                switch self {
                case .command(let pid, _, _, _), .clear(let pid, _): return pid
                }
            }

            var time: Int64 {
                switch self {
                case .command(_, let time, _, _), .clear(_, let time): return time
                }
            }
        }

        /// What the terminal does with a report body.
        enum Outcome: Equatable {
            /// The mac or time check failed: the report has no effect at all.
            case ignored
            /// Verified but not accepted. Records of `pid` must be removed.
            case rejected(pid: Int32?)
            case accepted(Report)
        }

        /// Verifies and parses a report body (everything after `7577;`).
        static func parse(_ body: String, token: String, now: Date = Date()) -> Outcome {
            // The mac covers the exact bytes before the final ":mac=".
            guard let macRange = body.range(of: ":mac=", options: .backwards) else { return .ignored }
            let signed = body[..<macRange.lowerBound]
            let mac = body[macRange.upperBound...]
            guard mac.utf8.count == 64, mac.utf8.allSatisfy(isLowerHex) else { return .ignored }
            let digest = SHA256.hash(data: Data("\(signed):\(token)".utf8))
            let expected = digest.map { String(format: "%02x", $0) }.joined()
            guard constantTimeEqual(expected, String(mac)) else { return .ignored }

            // Then the time, before anything else is decoded.
            var pairs: [String: String] = [:]
            var malformed = false
            for pair in signed.split(separator: ":", omittingEmptySubsequences: false) {
                guard let equals = pair.firstIndex(of: "=") else { malformed = true; continue }
                let key = String(pair[..<equals])
                let value = String(pair[pair.index(after: equals)...])
                guard !key.isEmpty, key.utf8.allSatisfy({ (UInt8(ascii: "a")...UInt8(ascii: "z")).contains($0) }),
                      value.utf8.allSatisfy(isValueByte), pairs[key] == nil, key != "mac" else {
                    malformed = true
                    continue
                }
                pairs[key] = value
            }
            guard let timeValue = pairs["time"], let time = positiveInteger(timeValue, as: Int64.self) else {
                // Without a valid time the report cannot pass the time check.
                return .ignored
            }
            let current = Int64(now.timeIntervalSince1970)
            guard abs(current - time) <= timeWindow else { return .ignored }

            let pid = pairs["pid"].flatMap { positiveInteger($0, as: Int32.self) }
            guard !malformed, let pid else { return .rejected(pid: pid) }

            if let need = pairs["need"] {
                let names = need.split(separator: ",", omittingEmptySubsequences: false).map(String.init)
                guard names.allSatisfy(implementedKeys.contains) else { return .rejected(pid: pid) }
            }

            switch (pairs["argv"], pairs["clear"]) {
            case (nil, "1"?):
                guard pairs["cwd"] == nil else { return .rejected(pid: pid) }
                return .accepted(.clear(pid: pid, time: time))

            case (let argvValue?, nil):
                let encoded = argvValue.split(separator: ",", omittingEmptySubsequences: false)
                guard encoded.count <= maxArgvElements else { return .rejected(pid: pid) }
                var argv: [String] = []
                var total = 0
                for element in encoded {
                    guard let text = decodeText(element) else { return .rejected(pid: pid) }
                    total += text.utf8.count
                    argv.append(text)
                }
                guard total <= maxDecodedBytes, let program = argv.first, isProgram(program) else {
                    return .rejected(pid: pid)
                }
                var cwd: String?
                if let cwdValue = pairs["cwd"] {
                    guard let text = decodeText(Substring(cwdValue)), text.hasPrefix("/") else {
                        return .rejected(pid: pid)
                    }
                    cwd = text
                }
                return .accepted(.command(pid: pid, time: time, argv: argv, cwd: cwd))

            default:
                // Exactly one of argv and clear, and clear must be 1.
                return .rejected(pid: pid)
            }
        }

        /// A bare command name that does not start with `-`, or an absolute path.
        private static func isProgram(_ program: String) -> Bool {
            if program.hasPrefix("/") { return true }
            return !program.isEmpty && !program.hasPrefix("-") && !program.contains("/")
        }

        /// Standard base64 of UTF-8 text without control characters. Padding is
        /// optional, but when present it must be the correct amount.
        private static func decodeText(_ element: Substring) -> String? {
            var encoded = String(element)
            if encoded.contains("=") {
                guard encoded.utf8.count % 4 == 0 else { return nil }
            } else {
                switch encoded.utf8.count % 4 {
                case 0: break
                case 1: return nil
                default: encoded += String(repeating: "=", count: 4 - encoded.utf8.count % 4)
                }
            }
            guard let data = Data(base64Encoded: encoded),
                  let text = String(bytes: data, encoding: .utf8),
                  !Ghostty.Shell.containsControlCharacters(text) else { return nil }
            return text
        }

        private static func positiveInteger<T: FixedWidthInteger>(_ value: String, as: T.Type) -> T? {
            guard let first = value.utf8.first, first != UInt8(ascii: "0"),
                  value.utf8.allSatisfy({ (UInt8(ascii: "0")...UInt8(ascii: "9")).contains($0) }) else { return nil }
            return T(value)
        }

        private static func isLowerHex(_ byte: UInt8) -> Bool {
            (UInt8(ascii: "0")...UInt8(ascii: "9")).contains(byte) || (UInt8(ascii: "a")...UInt8(ascii: "f")).contains(byte)
        }

        /// `[A-Za-z0-9_.,+/=-]`
        private static func isValueByte(_ byte: UInt8) -> Bool {
            switch byte {
            case UInt8(ascii: "A")...UInt8(ascii: "Z"), UInt8(ascii: "a")...UInt8(ascii: "z"),
                 UInt8(ascii: "0")...UInt8(ascii: "9"):
                return true
            default:
                return "_.,+/=-".utf8.contains(byte)
            }
        }

        private static func constantTimeEqual(_ lhs: String, _ rhs: String) -> Bool {
            let lhs = Array(lhs.utf8), rhs = Array(rhs.utf8)
            guard lhs.count == rhs.count else { return false }
            return zip(lhs, rhs).reduce(UInt8(0)) { $0 | ($1.0 ^ $1.1) } == 0
        }

        // MARK: Owning process

        /// What the terminal remembers about the owning process, so that a new
        /// process reusing the pid is not mistaken for the owner.
        struct Owner: Codable, Equatable {
            let pid: Int32
            /// Process start time in microseconds since the Unix epoch.
            let startTime: UInt64
        }

        /// The owner of `pid` if it runs as this user on the given pty.
        static func owner(pid: Int32, tty: String?) -> Owner? {
            guard let info = bsdInfo(pid), info.pbi_uid == getuid(), let tty else { return nil }
            var status = stat()
            let path = tty.hasPrefix("/") ? tty : "/dev/\(tty)"
            guard stat(path, &status) == 0, info.e_tdev == UInt32(bitPattern: status.st_rdev) else { return nil }
            return Owner(pid: pid, startTime: startTime(info))
        }

        /// Whether the owner is still the same running process.
        static func isAlive(_ owner: Owner) -> Bool {
            guard let info = bsdInfo(owner.pid) else { return false }
            return startTime(info) == owner.startTime
        }

        private static func bsdInfo(_ pid: Int32) -> proc_bsdinfo? {
            var info = proc_bsdinfo()
            let size = Int32(MemoryLayout.size(ofValue: info))
            guard proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size else { return nil }
            return info
        }

        private static func startTime(_ info: proc_bsdinfo) -> UInt64 {
            info.pbi_start_tvsec * 1_000_000 + info.pbi_start_tvusec
        }
    }

    /// An accepted OSC 7577 report: what the terminal resumes after a restart.
    struct ProgramResumeRecord: Codable, Equatable {
        let argv: [String]
        let cwd: String?
        let owner: ProgramResume.Owner
        /// The time of the report, to reject older reports from the same owner.
        let time: Int64

        /// The command for the user's shell to run, as typed input. Every
        /// element is quoted so it reaches the program as one argument, and
        /// `command` keeps shell functions or aliases from replacing it.
        var shellInput: String? { Self.shellInput(argv) }

        /// A command that starts an independent copy of the program, if it has
        /// one. Pi resumes with `--session <id>` and forks with `--fork <id>`;
        /// every other flag it reported still applies to the copy.
        var forkShellInput: String? {
            guard URL(fileURLWithPath: argv[0]).lastPathComponent == "pi",
                  let index = argv.firstIndex(of: "--session"), index + 1 < argv.count else { return nil }
            var fork = argv
            fork[index] = "--fork"
            return Self.shellInput(fork)
        }

        private static func shellInput(_ argv: [String]) -> String? {
            guard !argv.isEmpty, !argv.contains(where: Ghostty.Shell.containsControlCharacters) else { return nil }
            return "command " + argv.map(Ghostty.Shell.quote).joined(separator: " ")
        }
    }
}
