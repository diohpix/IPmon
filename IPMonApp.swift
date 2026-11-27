// IPMon — 내 PC의 Inbound / Outbound 연결 IP 목록을 보여주는 macOS GUI 앱
//
// 빌드: ./build.sh   →  IPMon.app 생성
//
// 방향 판정: 로컬 포트가 LISTEN 중인 포트면 Inbound, 아니면 Outbound.

import SwiftUI
import AppKit

// MARK: - 연결 수집 (lsof)

struct Socket {
    var pid = 0
    var process = ""
    var proto = ""
    var name = ""
    var state = ""
}

struct Conn: Hashable {
    let proto: String
    let remoteIp: String
    let remotePort: String
    let localIp: String
    let localPort: String
    let process: String
    let pid: Int
    let state: String
}

/// "1.2.3.4:80" / "[::1]:80" -> (ip, port)
func splitAddr(_ addr: String) -> (ip: String, port: String) {
    guard let i = addr.lastIndex(of: ":") else { return (addr, "") }
    let host = addr[..<i].trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
    return (host, String(addr[addr.index(after: i)...]))
}

func readSockets() throws -> [Socket] {
    let task = Process()
    task.executableURL = URL(fileURLWithPath: "/usr/sbin/lsof")
    task.arguments = ["-nP", "-iTCP", "-iUDP", "-FpcPnT"]
    let pipe = Pipe()
    task.standardOutput = pipe
    task.standardError = FileHandle.nullDevice
    try task.run()
    let data = pipe.fileHandleForReading.readDataToEndOfFile()
    task.waitUntilExit()

    var socks: [Socket] = []
    var pid = 0
    var cmd = ""
    var inFile = false
    for line in String(decoding: data, as: UTF8.self).split(separator: "\n") {
        guard let key = line.first else { continue }
        let val = String(line.dropFirst())
        switch key {
        case "p": pid = Int(val) ?? 0; inFile = false
        case "c": cmd = val
        case "f": socks.append(Socket(pid: pid, process: cmd)); inFile = true
        case "P" where inFile: socks[socks.count - 1].proto = val
        case "n" where inFile: socks[socks.count - 1].name = val
        case "T" where inFile && val.hasPrefix("ST="):
            socks[socks.count - 1].state = String(val.dropFirst(3))
        default: break
        }
    }
    return socks
}

func isLoopback(_ ip: String) -> Bool {
    ip.hasPrefix("127.") || ip == "::1" || ip.hasPrefix("fe80:1::")  // fe80:1:: = lo0 링크로컬
}

func collect(includeLocal: Bool) throws -> (inbound: [Conn], outbound: [Conn]) {
    let socks = try readSockets()
    let listenPorts = Set(socks.filter { $0.proto == "TCP" && $0.state == "LISTEN" }
                               .map { splitAddr($0.name).port })
    var inbound: [Conn] = [], outbound: [Conn] = []
    var seen = Set<Conn>()
    for s in socks {
        // "->" 가 없으면 LISTEN 또는 연결되지 않은 UDP 소켓
        guard let arrow = s.name.range(of: "->") else { continue }
        let local = splitAddr(String(s.name[..<arrow.lowerBound]))
        let remote = splitAddr(String(s.name[arrow.upperBound...]))
        if !includeLocal && isLoopback(remote.ip) { continue }
        let conn = Conn(proto: s.proto, remoteIp: remote.ip, remotePort: remote.port,
                        localIp: local.ip, localPort: local.port,
                        process: s.process, pid: s.pid, state: s.state)
        // fork된 프로세스가 같은 소켓을 공유하는 경우 중복 제거
        guard seen.insert(conn).inserted else { continue }
        if s.proto == "TCP" && listenPorts.contains(local.port) {
            inbound.append(conn)
        } else {
            outbound.append(conn)
        }
    }
    return (inbound, outbound)
}

/// 숫자 순 정렬용 키: IPv4 먼저, 그 다음 IPv6 (바이트를 16진수 문자열로)
func ipSortKey(_ ip: String) -> String {
    let host = String(ip.split(separator: "%").first ?? "")
    var bytes: [UInt8]
    var v4 = in_addr(), v6 = in6_addr()
    if inet_pton(AF_INET, host, &v4) == 1 {
        bytes = [4] + withUnsafeBytes(of: &v4) { Array($0) }
    } else if inet_pton(AF_INET6, host, &v6) == 1 {
        bytes = [6] + withUnsafeBytes(of: &v6) { Array($0) }
    } else {
        return "9" + ip
    }
    return bytes.map { String(format: "%02x", $0) }.joined()
}

// MARK: - IP 소유자 조회 (whois + 역방향 DNS)

struct Owner {
    var org = ""
    var country = ""
    var host = ""
    var isPrivate = false
    /// 조회에 실패한 경우 이 시각 이후 다시 시도
    var retryAt: Date?

    var label: String {
        if isPrivate { return "사설/로컬 네트워크" }
        if org.isEmpty { return country }
        return country.isEmpty ? org : "\(org) (\(country))"
    }
}

/// 사설·루프백·링크로컬·멀티캐스트 등 whois로 조회할 수 없는 주소
func isPrivateIP(_ ip: String) -> Bool {
    let host = String(ip.split(separator: "%").first ?? "")
    var v4 = in_addr(), v6 = in6_addr()
    if inet_pton(AF_INET, host, &v4) == 1 {
        let b = withUnsafeBytes(of: &v4) { Array($0) }
        return b[0] == 0 || b[0] == 10 || b[0] == 127 || b[0] >= 224
            || (b[0] == 172 && (16...31).contains(b[1]))
            || (b[0] == 192 && b[1] == 168)
            || (b[0] == 169 && b[1] == 254)
            || (b[0] == 100 && (64...127).contains(b[1]))  // CGNAT
    }
    if inet_pton(AF_INET6, host, &v6) == 1 {
        let b = withUnsafeBytes(of: &v6) { Array($0) }
        return b[0] == 0xff                                // 멀티캐스트
            || (b[0] & 0xfe) == 0xfc                       // ULA fc00::/7
            || (b[0] == 0xfe && (b[1] & 0xc0) == 0x80)     // 링크로컬 fe80::/10
            || b[..<15].allSatisfy { $0 == 0 }             // ::, ::1
    }
    return true
}

func reverseDNS(_ ip: String) -> String {
    var hints = addrinfo()
    hints.ai_flags = AI_NUMERICHOST
    var res: UnsafeMutablePointer<addrinfo>?
    guard getaddrinfo(ip, nil, &hints, &res) == 0, let ai = res else { return "" }
    defer { freeaddrinfo(res) }
    var buf = [CChar](repeating: 0, count: Int(NI_MAXHOST))
    guard getnameinfo(ai.pointee.ai_addr, ai.pointee.ai_addrlen,
                      &buf, socklen_t(buf.count), nil, 0, NI_NAMEREQD) == 0 else { return "" }
    return String(cString: buf)
}

func runWhois(_ ip: String) -> String {
    let task = Process()
    task.executableURL = URL(fileURLWithPath: "/usr/bin/whois")
    task.arguments = [ip]
    let pipe = Pipe()
    task.standardOutput = pipe
    task.standardError = FileHandle.nullDevice
    guard (try? task.run()) != nil else { return "" }
    // 응답 없는 whois 서버에 걸려도 10초 뒤에는 포기
    let killer = DispatchWorkItem { if task.isRunning { task.terminate() } }
    DispatchQueue.global().asyncAfter(deadline: .now() + 10, execute: killer)
    let data = pipe.fileHandleForReading.readDataToEndOfFile()
    task.waitUntilExit()
    killer.cancel()
    return String(data: data, encoding: .utf8) ?? String(data: data, encoding: .isoLatin1) ?? ""
}

/// whois 응답에서 기관명과 국가를 뽑는다.
/// 응답에는 IANA → 대륙별 레지스트리 → 국가 레지스트리 순으로 레코드가 이어지므로
/// 가장 마지막(가장 구체적인) 주소 대역 레코드의 값을 쓴다.
func parseWhois(_ text: String) -> (org: String, country: String) {
    var org = "", descr = "", netname = "", country = ""
    for line in text.split(whereSeparator: \.isNewline) {
        guard let colon = line.firstIndex(of: ":") else { continue }
        let key = line[..<colon].trimmingCharacters(in: .whitespaces).lowercased()
        let val = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
        if val.isEmpty { continue }
        switch key {
        case "netrange", "inetnum", "inet6num", "ipv4 address", "ipv6 address", "ipv4주소", "ipv6주소":
            org = ""; descr = ""; netname = ""
        case "orgname", "org-name", "custname", "owner", "organization name", "기관명":
            org = val
        case "descr":
            if descr.isEmpty { descr = val }
        case "netname":
            netname = val
        case "country":
            let code = val.prefix { $0.isLetter }.uppercased()
            if code.count == 2 { country = code }
        default:
            break
        }
    }
    return (org.isEmpty ? (descr.isEmpty ? netname : descr) : org, country)
}

func lookupOwner(_ ip: String) -> Owner {
    var owner = Owner(host: reverseDNS(ip), isPrivate: isPrivateIP(ip))
    if !owner.isPrivate {
        (owner.org, owner.country) = parseWhois(runWhois(ip))
        if owner.org.isEmpty && owner.host.isEmpty {
            owner.retryAt = Date().addingTimeInterval(300)
        }
    }
    return owner
}

enum OwnerResolver {
    /// whois·DNS는 블로킹 호출이라 전용 큐에서 동시에 몇 개씩만 실행한다
    private static let queue: OperationQueue = {
        let q = OperationQueue()
        q.maxConcurrentOperationCount = 6
        return q
    }()

    static func lookup(_ ip: String) async -> Owner {
        await withCheckedContinuation { c in
            queue.addOperation { c.resume(returning: lookupOwner(ip)) }
        }
    }
}

// MARK: - 화면 모델

/// 원격 IP 하나에 대한 표의 한 행
struct Row: Identifiable {
    let ip: String
    let ipKey: String
    let count: Int
    let ports: String
    let processes: String
    let owner: String
    let host: String
    var id: String { ip }

    func matches(_ query: String) -> Bool {
        query.isEmpty || [ip, ports, processes, owner, host].contains {
            $0.localizedCaseInsensitiveContains(query)
        }
    }
}

func makeRows(_ conns: [Conn], owners: [String: Owner], port: (Conn) -> String) -> [Row] {
    Dictionary(grouping: conns, by: { $0.remoteIp }).map { ip, g in
        Row(ip: ip, ipKey: ipSortKey(ip), count: g.count,
            ports: Set(g.map { "\($0.proto.lowercased())/\(port($0))" }).sorted().joined(separator: ", "),
            processes: Set(g.map { "\($0.process)(\($0.pid))" }).sorted().joined(separator: ", "),
            owner: owners[ip]?.label ?? "조회 중…",
            host: owners[ip]?.host ?? "")
    }
}

@MainActor
final class Model: ObservableObject {
    @Published var inbound: [Row] = []
    @Published var outbound: [Row] = []
    @Published var inboundConns = 0
    @Published var outboundConns = 0
    @Published var updated: Date?
    @Published var error: String?

    private var conns: (inbound: [Conn], outbound: [Conn]) = ([], [])
    private var owners: [String: Owner] = [:]
    private var pending = Set<String>()

    func refresh(includeLocal: Bool) async {
        let result = await Task.detached { Result { try collect(includeLocal: includeLocal) } }.value
        switch result {
        case .success(let r):
            conns = r
            inboundConns = r.inbound.count
            outboundConns = r.outbound.count
            updated = Date()
            error = nil
            rebuildRows()
            resolveOwners()
        case .failure(let e):
            error = "lsof 실행 실패: \(e.localizedDescription)"
        }
    }

    private func rebuildRows() {
        inbound = makeRows(conns.inbound, owners: owners) { $0.localPort }
        outbound = makeRows(conns.outbound, owners: owners) { $0.remotePort }
    }

    /// 아직 조회하지 않은 IP의 소유자를 백그라운드에서 조회한다 (결과는 앱 실행 중 캐시)
    private func resolveOwners() {
        let now = Date()
        for ip in Set((conns.inbound + conns.outbound).map(\.remoteIp)) where !pending.contains(ip) {
            if let known = owners[ip], known.retryAt.map({ $0 > now }) ?? true { continue }
            pending.insert(ip)
            Task {
                let owner = await OwnerResolver.lookup(ip)
                pending.remove(ip)
                owners[ip] = owner
                rebuildRows()
            }
        }
    }
}

// MARK: - 뷰

struct ConnTable: View {
    let title: String
    let systemImage: String
    let tint: Color
    let rows: [Row]
    let connCount: Int
    let portLabel: String

    @State private var sortOrder = [KeyPathComparator(\Row.ipKey)]
    @State private var selection = Set<Row.ID>()

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack {
                Label(title, systemImage: systemImage)
                    .font(.headline)
                    .foregroundStyle(tint)
                Spacer()
                Text("IP \(rows.count)개 / 연결 \(connCount)건")
                    .foregroundStyle(.secondary)
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 8)

            Table(rows.sorted(using: sortOrder), selection: $selection, sortOrder: $sortOrder) {
                TableColumn("원격 IP", value: \.ipKey) { row in
                    Text(row.ip).font(.body.monospaced())
                }
                .width(min: 120, ideal: 200)
                TableColumn("소유 기관", value: \.owner)
                    .width(min: 100, ideal: 200)
                TableColumn("호스트명", value: \.host)
                    .width(min: 80, ideal: 180)
                TableColumn("연결수", value: \.count) { row in
                    Text("\(row.count)").monospacedDigit()
                }
                .width(60)
                TableColumn(portLabel, value: \.ports)
                    .width(min: 80, ideal: 140)
                TableColumn("프로세스(PID)", value: \.processes)
            }
            .contextMenu(forSelectionType: Row.ID.self) { ids in
                if !ids.isEmpty {
                    Button("IP 복사") {
                        NSPasteboard.general.clearContents()
                        NSPasteboard.general.setString(ids.sorted().joined(separator: "\n"), forType: .string)
                    }
                }
            }
            .overlay {
                if rows.isEmpty {
                    Text("연결 없음").foregroundStyle(.secondary)
                }
            }
        }
        .frame(minHeight: 140)
    }
}

struct ContentView: View {
    @StateObject private var model = Model()
    @State private var query = ""
    @State private var includeLocal = false
    @State private var autoRefresh = true
    @State private var interval = 2.0

    /// 이 값이 바뀌면 갱신 루프를 다시 시작한다
    private var loopKey: String { "\(includeLocal)-\(autoRefresh)-\(interval)" }

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 14) {
                TextField("IP, 기관, 호스트, 포트, 프로세스 검색", text: $query)
                    .textFieldStyle(.roundedBorder)
                    .frame(maxWidth: 260)
                Toggle("localhost 포함", isOn: $includeLocal)
                Spacer()
                Toggle("자동 갱신", isOn: $autoRefresh)
                Picker("간격", selection: $interval) {
                    Text("1초").tag(1.0)
                    Text("2초").tag(2.0)
                    Text("5초").tag(5.0)
                    Text("10초").tag(10.0)
                }
                .labelsHidden()
                .frame(width: 70)
                .disabled(!autoRefresh)
                Button {
                    Task { await model.refresh(includeLocal: includeLocal) }
                } label: {
                    Label("새로 고침", systemImage: "arrow.clockwise")
                }
                .keyboardShortcut("r")
            }
            .padding(10)

            Divider()

            VSplitView {
                ConnTable(title: "Inbound (외부 → 내 PC)", systemImage: "arrow.down.circle.fill",
                          tint: .green, rows: model.inbound.filter { $0.matches(query) },
                          connCount: model.inboundConns, portLabel: "내 포트")
                ConnTable(title: "Outbound (내 PC → 외부)", systemImage: "arrow.up.circle.fill",
                          tint: .blue, rows: model.outbound.filter { $0.matches(query) },
                          connCount: model.outboundConns, portLabel: "원격 포트")
            }

            Divider()

            HStack {
                if let error = model.error {
                    Label(error, systemImage: "exclamationmark.triangle.fill").foregroundStyle(.red)
                } else if let updated = model.updated {
                    Text("마지막 갱신: \(updated.formatted(date: .omitted, time: .standard))")
                }
                Spacer()
                if geteuid() != 0 {
                    Text("현재 사용자 프로세스의 연결만 표시됩니다")
                }
            }
            .font(.caption)
            .foregroundStyle(.secondary)
            .padding(.horizontal, 12)
            .padding(.vertical, 6)
        }
        .frame(minWidth: 860, minHeight: 480)
        .task(id: loopKey) {
            repeat {
                await model.refresh(includeLocal: includeLocal)
                try? await Task.sleep(nanoseconds: UInt64(interval * 1_000_000_000))
            } while autoRefresh && !Task.isCancelled
        }
    }
}

final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }
}

@main
struct IPMonApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var delegate

    var body: some Scene {
        Window("IP 모니터", id: "main") {
            ContentView()
        }
        .defaultSize(width: 1180, height: 640)
    }
}
