import Darwin
import Foundation

/// Uses the separately installed LocalDevVPN app instead of the embedded packet
/// tunnel, so the app can be signed without the Network Extensions capability.
/// LocalDevVPN is started and stopped by the user; this type only observes it.
@MainActor final class ExternalTunnel {
    enum Status { case connected, disconnected }
    enum Failure: Error { case notRunning }

    var status: Status { Self.interfaceIsUp() ? .connected : .disconnected }

    /// Waits briefly so returning from LocalDevVPN does not race its startup.
    func connect(displayName: String) async throws {
        for _ in 0..<20 {
            if status == .connected { return }
            try await Task.sleep(for: .milliseconds(150))
        }
        throw Failure.notRunning
    }

    /// The VPN belongs to another app, which iOS doesn't let us stop.
    func disconnect() {}

    /// True when a tunnel interface has an address in LocalDevVPN's 10.7.x.x range.
    private static func interfaceIsUp() -> Bool {
        var list: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&list) == 0 else { return false }
        defer { freeifaddrs(list) }
        var next = list
        while let entry = next {
            next = entry.pointee.ifa_next
            guard let address = entry.pointee.ifa_addr,
                  address.pointee.sa_family == UInt8(AF_INET),
                  entry.pointee.ifa_flags & UInt32(IFF_UP) != 0,
                  String(cString: entry.pointee.ifa_name).hasPrefix("utun") else { continue }
            let ip = address.withMemoryRebound(to: sockaddr_in.self, capacity: 1) {
                UInt32(bigEndian: $0.pointee.sin_addr.s_addr)
            }
            if ip >> 16 == (10 << 8 | 7) { return true }
        }
        return false
    }
}
