// SPDX-License-Identifier: Apache-2.0
import Darwin
import Foundation
import Virtualization

enum Failure: Error { case invalid }

struct Config: Decodable {
    let timeout_ms: Int
    let cpu_count: Int
    let memory_bytes: UInt64
    let network_devices: Int
    let socket_devices: Int
    let vsock_port: UInt32
    let vsock_uds_path: String
    let kernel_path: String
    let initrd_path: String?
    let rootfs_path: String
    let boot_args: String

    func validate() throws {
        guard (1...3600000).contains(timeout_ms), (1...4).contains(cpu_count),
              (64...2048).contains(memory_bytes >> 20),
              memory_bytes % (1 << 20) == 0,
              network_devices == 0, socket_devices == 1,
              vsock_port > 0, vsock_port < UInt32.max,
              vsock_uds_path.utf8.count < 104,
              boot_args == "console=hvc0 reboot=k panic=1"
        else { throw Failure.invalid }
        for path in [kernel_path, initrd_path, rootfs_path, vsock_uds_path].compactMap({ $0 }) {
            guard path.hasPrefix("/"), !path.utf8.contains(0),
                  !path.split(separator: "/").contains("..") else { throw Failure.invalid }
        }
    }

    func build() throws -> VZVirtualMachineConfiguration {
        let cfg = VZVirtualMachineConfiguration()
        let loader = VZLinuxBootLoader(kernelURL: URL(fileURLWithPath: kernel_path))
        loader.commandLine = boot_args
        if let path = initrd_path { loader.initialRamdiskURL = URL(fileURLWithPath: path) }
        cfg.bootLoader = loader
        cfg.cpuCount = cpu_count
        cfg.memorySize = memory_bytes
        let disk = try VZDiskImageStorageDeviceAttachment(
            url: URL(fileURLWithPath: rootfs_path), readOnly: true)
        cfg.storageDevices = [VZVirtioBlockDeviceConfiguration(attachment: disk)]
        cfg.networkDevices = []
        cfg.entropyDevices = [VZVirtioEntropyDeviceConfiguration()]
        cfg.socketDevices = [VZVirtioSocketDeviceConfiguration()]
        try cfg.validate()
        return cfg
    }
}

// A dedicated queue in each direction applies backpressure without buffering frames.
func pump(_ input: Int32, _ output: Int32) {
    var bytes = [UInt8](repeating: 0, count: 32768)
    defer { shutdown(output, SHUT_WR) }
    while true {
        let count = read(input, &bytes, bytes.count)
        if count < 0 && errno == EINTR { continue }
        if count <= 0 { return }
        var offset = 0
        while offset < count {
            let n = bytes.withUnsafeBytes { raw -> Int in
                guard let base = raw.baseAddress else { return -1 }
                return write(output, base.advanced(by: offset), count - offset)
            }
            if n < 0 && errno == EINTR { continue }
            if n <= 0 { return }
            offset += n
        }
    }
}

final class Runner: NSObject, VZVirtioSocketListenerDelegate, VZVirtualMachineDelegate {
    let vm: VZVirtualMachine
    let config: Config
    let listener = VZVirtioSocketListener()
    var guest: VZVirtioSocketConnection?
    var signals: [DispatchSourceSignal] = []
    var stopping = false

    init(_ cfg: VZVirtualMachineConfiguration, _ config: Config) {
        self.config = config
        vm = VZVirtualMachine(configuration: cfg)
        super.init()
        vm.delegate = self
        listener.delegate = self
    }

    func listener(_ listener: VZVirtioSocketListener, shouldAcceptNewConnection connection: VZVirtioSocketConnection,
                  from socketDevice: VZVirtioSocketDevice) -> Bool {
        guard guest == nil, connection.destinationPort == config.vsock_port else { return false }
        let host = socket(AF_UNIX, SOCK_STREAM, 0)
        guard host >= 0 else { return false }
        var address = sockaddr_un()
        let size = socklen_t(MemoryLayout<sockaddr_un>.size)
        address.sun_len = UInt8(size)
        address.sun_family = sa_family_t(AF_UNIX)
        let path = Array(config.vsock_uds_path.utf8) + [0]
        withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: path) }
        let result = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(host, $0, size) }
        }
        guard result == 0 else { close(host); return false }
        guest = connection
        let fd = connection.fileDescriptor
        let group = DispatchGroup()
        DispatchQueue.global().async(group: group) { pump(host, fd) }
        DispatchQueue.global().async(group: group) { pump(fd, host) }
        group.notify(queue: .main) { close(host); self.stop() }
        return true
    }

    func guestDidStop(_ virtualMachine: VZVirtualMachine) { exit(0) }
    func virtualMachine(_ virtualMachine: VZVirtualMachine, didStopWithError error: Error) { exit(1) }

    func stop() {
        guard !stopping else { return }
        stopping = true
        if vm.canRequestStop { try? vm.requestStop() }
        DispatchQueue.main.asyncAfter(deadline: .now() + 2) {
            if #available(macOS 12.0, *), self.vm.canStop {
                self.vm.stop { error in exit(error == nil ? 0 : 1) }
            } else { exit(0) }
        }
    }

    var timer: DispatchSourceTimer?
    var watcher: DispatchSourceProcess?

    func terminate() {
        if #available(macOS 12.0, *), vm.canStop {
            vm.stop { _ in exit(1) }
            DispatchQueue.global().asyncAfter(deadline: .now() + .milliseconds(100)) { _exit(1) }
        } else { exit(1) }
    }

    func run(parent: pid_t, deadline: DispatchTime) {
        guard parent > 1, getppid() == parent, DispatchTime.now() < deadline else { exit(1) }
        let source = DispatchSource.makeProcessSource(identifier: parent, eventMask: .exit, queue: .main)
        source.setEventHandler { self.terminate() }
        source.setRegistrationHandler { if getppid() != parent { self.terminate() } }
        watcher = source
        source.resume()
        let timeout = DispatchSource.makeTimerSource(queue: .main)
        timeout.schedule(deadline: deadline)
        timeout.setEventHandler { self.terminate() }
        timer = timeout
        timeout.resume()
        signal(SIGPIPE, SIG_IGN)
        for sig in [SIGINT, SIGTERM] {
            signal(sig, SIG_IGN)
            let source = DispatchSource.makeSignalSource(signal: sig, queue: .main)
            source.setEventHandler { self.stop() }
            signals.append(source)
            source.resume()
        }
        vm.start { result in
            guard case .success = result,
                  let device = self.vm.socketDevices.first as? VZVirtioSocketDevice
            else { exit(1) }
            device.setSocketListener(self.listener, forPort: self.config.vsock_port)
        }
    }
}

do {
    let started = DispatchTime.now()
    let parent = getppid()
    let args = CommandLine.arguments
    guard args.count == 6, args[4] == "--timeout-ms", let timeout = Int(args[5]), ["--check-config", "--run"].contains(args[1]),
          args[2] == "--config", args[3].hasPrefix("/") else { throw Failure.invalid }
    let fd = open(args[3], O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
    guard fd >= 0 else { throw Failure.invalid }
    let file = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
    var info = stat()
    guard fstat(fd, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG,
          (1...65536).contains(info.st_size),
          let data = try file.read(upToCount: 65536), data.count == info.st_size,
          let object = try JSONSerialization.jsonObject(with: data) as? [String: Any],
          Set(object.keys).isSubset(of: ["cpu_count","memory_bytes","network_devices","socket_devices",
              "vsock_port","vsock_uds_path","kernel_path","initrd_path","rootfs_path","boot_args","timeout_ms"])
    else { throw Failure.invalid }
    try file.close()
    let config = try JSONDecoder().decode(Config.self, from: data)
    try config.validate()
    guard config.timeout_ms == timeout else { throw Failure.invalid }
    let media = [config.kernel_path, config.rootfs_path, config.initrd_path].compactMap { $0 }
    if args[1] == "--check-config" {
        if media.allSatisfy({ FileManager.default.fileExists(atPath: $0) }) {
            _ = try config.build()
        } else if media.contains(where: { FileManager.default.fileExists(atPath: $0) }) {
            throw Failure.invalid
        }
        let summary: [String: Any] = ["status": "ok", "network_devices": 0, "socket_devices": 1,
                                      "cpu_count": config.cpu_count, "memory_bytes": config.memory_bytes]
        FileHandle.standardOutput.write(try JSONSerialization.data(withJSONObject: summary))
    } else {
        let runner = Runner(try config.build(), config)
        runner.run(parent: parent, deadline: started + .milliseconds(timeout))
        withExtendedLifetime(runner) { RunLoop.main.run() }
    }
} catch {
    FileHandle.standardError.write(Data("VM configuration failed: \((error as NSError).domain) \((error as NSError).code) \((error as NSError).localizedDescription)\n".utf8))
    exit(1)
}
