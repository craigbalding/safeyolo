import Darwin
import Foundation
import Virtualization

enum VMConfigurationError: LocalizedError {
    case fileNotFound(String)
    case invalidConfiguration(String)

    var errorDescription: String? {
        switch self {
        case .fileNotFound(let path):
            return "File not found: \(path)"
        case .invalidConfiguration(let reason):
            return "Invalid VM configuration: \(reason)"
        }
    }
}

struct VMConfiguration {

    #if RESEARCH_GUEST
    private static var researchNICObserver: DispatchSourceRead?
    #endif

    // Built only for the bounded #2149 prototype. The ordinary build retains
    // direct Linux boot and its read-only root disk.
    private static var researchEFIStore: String? {
        #if RESEARCH_GUEST
        return ProcessInfo.processInfo.environment["SAFEYOLO_RESEARCH_EFI_STORE"]
        #else
        return nil
        #endif
    }

    /// Build a VZVirtualMachineConfiguration from RunConfig.
    ///
    /// - Parameter machineIdentifier: Optional explicit `VZGenericMachineIdentifier`.
    ///   On cold boot, pass a freshly generated identifier and persist its
    ///   `dataRepresentation` in the snapshot sidecar. On restore, decode the
    ///   sidecar's base64 identifier back into a `VZGenericMachineIdentifier`
    ///   and pass it here — VZ requires the restored VM to carry the SAME
    ///   machine identity it had at save time, or `restoreMachineStateFrom`
    ///   fails with EINVAL ("invalid argument").
    static func build(
        from config: RunConfig,
        machineIdentifier: VZGenericMachineIdentifier? = nil,
        consoleCapture: VMIncidentCapture? = nil
    ) throws -> VZVirtualMachineConfiguration {
        // Validate file paths exist
        var requiredPaths: [(String, String)] = [
            (config.kernelPath, "kernel"),
            (config.initrdPath, "initrd"),
            (config.rootfsPath, "rootfs"),
        ]
        if !config.overlayPath.isEmpty {
            requiredPaths.append((config.overlayPath, "overlay"))
        }
        for disk in config.disks {
            requiredPaths.append((disk.path, "disk(\(disk.identifier))"))
        }
        for (path, label) in requiredPaths {
            let expanded = NSString(string: path).expandingTildeInPath
            guard FileManager.default.fileExists(atPath: expanded) else {
                throw VMConfigurationError.fileNotFound("\(label): \(expanded)")
            }
        }

        let vmConfig = VZVirtualMachineConfiguration()

        // CPU and memory
        let cpuCount = max(1, min(config.cpus, VZVirtualMachineConfiguration.maximumAllowedCPUCount))
        vmConfig.cpuCount = cpuCount

        let memoryBytes = UInt64(config.memoryMB) * 1024 * 1024
        let minMem = VZVirtualMachineConfiguration.minimumAllowedMemorySize
        let maxMem = VZVirtualMachineConfiguration.maximumAllowedMemorySize
        vmConfig.memorySize = max(minMem, min(memoryBytes, maxMem))

        // Platform — pin the machine identifier so save/restore works across
        // processes. Without this, VZ creates a fresh random identifier per
        // VZGenericPlatformConfiguration and restore fails with EINVAL.
        let platform = VZGenericPlatformConfiguration()
        if let identifier = machineIdentifier {
            platform.machineIdentifier = identifier
        }
        vmConfig.platform = platform

        // Boot loader
        vmConfig.bootLoader = try createBootLoader(config: config)

        // Serial console: route guest kernel printk + userspace /dev/console
        // writes to a per-agent log. Falling back next to the rootfs is kept
        // for direct helper invocations, but SafeYolo always passes
        // --serial-log because the default rootfs is shared by all agents.
        let consoleLogURL: URL
        if !config.serialLogPath.isEmpty {
            let serialExpanded = NSString(string: config.serialLogPath).expandingTildeInPath
            consoleLogURL = URL(fileURLWithPath: serialExpanded)
        } else {
            let rootfsExpanded = NSString(string: config.rootfsPath).expandingTildeInPath
            consoleLogURL = URL(fileURLWithPath: rootfsExpanded)
                .deletingLastPathComponent()
                .appendingPathComponent("console.log")
        }
        if let consoleCapture {
            let serial = VZVirtioConsoleDeviceSerialPortConfiguration()
            serial.attachment = VZFileHandleSerialPortAttachment(fileHandleForReading:nil,fileHandleForWriting:consoleCapture.pipe.fileHandleForWriting)
            vmConfig.serialPorts = [serial]
        } else {
            vmConfig.serialPorts = [createSerialPort(toFileAt: consoleLogURL)]
        }

        // Root disk (/dev/vda), optional overlay upper (/dev/vdb), and any
        // extra Virtio-blk data disks (matched in guest via /sys/block/vd*/serial).
        // Order matters for vda/vdb — the guest's initramfs hard-codes /dev/vdb
        // as the overlay upper when present.
        var storageDevices: [VZStorageDeviceConfiguration] = [
            try createBlockDisk(path: config.rootfsPath, readOnly: researchEFIStore == nil)
        ]
        if !config.overlayPath.isEmpty {
            storageDevices.append(
                try createBlockDisk(path: config.overlayPath, readOnly: false)
            )
        }
        for disk in config.disks {
            storageDevices.append(
                try createBlockDisk(path: disk.path, readOnly: disk.readOnly, identifier: disk.identifier)
            )
        }
        vmConfig.storageDevices = storageDevices

        // No virtio-net: the sandbox has no external network interface.
        // All egress goes through vsock → host UDS → mitmproxy's
        // per-agent UnixInstance. This is structural isolation — there's
        // no other path out, no firewall rules to misconfigure.
        #if RESEARCH_GUEST
        if ProcessInfo.processInfo.environment["SAFEYOLO_RESEARCH_NIC"] == "isolated" {
            // Both ends stay in this helper. The host end observes and drops
            // frames; it has no forwarding, NAT, DNS or external socket.
            var pair: [Int32] = [-1, -1]
            guard socketpair(AF_UNIX, SOCK_DGRAM, 0, &pair) == 0 else {
                throw VMConfigurationError.invalidConfiguration("research NIC socketpair failed")
            }
            let device = VZVirtioNetworkDeviceConfiguration()
            device.attachment = VZFileHandleNetworkDeviceAttachment(
                fileHandle: FileHandle(fileDescriptor: pair[0], closeOnDealloc: true))
            vmConfig.networkDevices = [device]
            let hostFD = pair[1]
            let observer = DispatchSource.makeReadSource(
                fileDescriptor: hostFD, queue: DispatchQueue(label: "research-nic"))
            var observations = 0
            observer.setEventHandler {
                var frame = [UInt8](repeating: 0, count: 65536)
                let count = recv(hostFD, &frame, frame.count, MSG_DONTWAIT)
                if count >= 14 && observations < 16 {
                    observations += 1
                    Log.info("research-nic", "dropped bytes=\(count) etherType=\(String(format: "%02x%02x", frame[12], frame[13]))")
                }
            }
            observer.setCancelHandler { close(hostFD) }
            researchNICObserver = observer
            observer.resume()
        }
        #endif

        // VirtioFS shares
        if !config.shares.isEmpty {
            vmConfig.directorySharingDevices = config.shares.map { share in
                createFileSystemDevice(hostPath: share.hostPath, tag: share.tag, readOnly: share.readOnly)
            }
        }
        // Prepare one empty device on an explicit start. Runtime updates add
        // only named directories, never a broad parent directory.
        let extra = VZVirtioFileSystemDeviceConfiguration(tag: ExtraDirectories.tag)
        extra.share = VZMultipleDirectoryShare(directories: [:])
        vmConfig.directorySharingDevices.append(extra)

        // vsock (for terminal and host-guest IPC)
        vmConfig.socketDevices = [VZVirtioSocketDeviceConfiguration()]

        // Entropy
        vmConfig.entropyDevices = [VZVirtioEntropyDeviceConfiguration()]

        // Memory balloon
        vmConfig.memoryBalloonDevices = [VZVirtioTraditionalMemoryBalloonDeviceConfiguration()]

        return vmConfig
    }

    // MARK: - Boot loader

    private static func createBootLoader(config: RunConfig) throws -> VZBootLoader {
        if let store = researchEFIStore {
            let url = URL(fileURLWithPath: store)
            let loader = VZEFIBootLoader()
            if FileManager.default.fileExists(atPath: store) {
                loader.variableStore = VZEFIVariableStore(url: url)
            } else {
                loader.variableStore = try VZEFIVariableStore(creatingVariableStoreAt: url)
            }
            return loader
        }
        let kernelPath = NSString(string: config.kernelPath).expandingTildeInPath
        let kernelURL = URL(fileURLWithPath: kernelPath)

        let bootLoader = VZLinuxBootLoader(kernelURL: kernelURL)
        bootLoader.commandLine = config.cmdline

        let initrdPath = NSString(string: config.initrdPath).expandingTildeInPath
        bootLoader.initialRamdiskURL = URL(fileURLWithPath: initrdPath)

        return bootLoader
    }

    // MARK: - Serial console

    private static func createSerialPort(toFileAt url: URL) -> VZVirtioConsoleDeviceSerialPortConfiguration {
        let serialPort = VZVirtioConsoleDeviceSerialPortConfiguration()

        // Create / truncate the log file — fresh per run so it only shows
        // this invocation's guest output. Append would mix runs together
        // and defeat the purpose of the probe.
        FileManager.default.createFile(atPath: url.path, contents: nil)
        guard let fh = FileHandle(forWritingAtPath: url.path) else {
            // Fall back to /dev/null so we don't fail the VM boot over a
            // log-file hiccup; we'll just not have console output visible.
            let devNull = FileHandle(forWritingAtPath: "/dev/null")!
            serialPort.attachment = VZFileHandleSerialPortAttachment(
                fileHandleForReading: nil,
                fileHandleForWriting: devNull
            )
            return serialPort
        }
        serialPort.attachment = VZFileHandleSerialPortAttachment(
            fileHandleForReading: nil,
            fileHandleForWriting: fh
        )
        return serialPort
    }

    // MARK: - Block disks

    private static func createBlockDisk(
        path: String,
        readOnly: Bool,
        identifier: String? = nil
    ) throws -> VZVirtioBlockDeviceConfiguration {
        let expanded = NSString(string: path).expandingTildeInPath
        let diskURL = URL(fileURLWithPath: expanded)

        let attachment = try VZDiskImageStorageDeviceAttachment(
            url: diskURL,
            readOnly: readOnly
        )

        let device = VZVirtioBlockDeviceConfiguration(attachment: attachment)
        if let identifier, !identifier.isEmpty {
            device.blockDeviceIdentifier = identifier
        }
        return device
    }

    // MARK: - VirtioFS directory sharing

    private static func createFileSystemDevice(
        hostPath: String,
        tag: String,
        readOnly: Bool
    ) -> VZVirtioFileSystemDeviceConfiguration {
        let expanded = NSString(string: hostPath).expandingTildeInPath
        let directoryURL = URL(fileURLWithPath: expanded, isDirectory: true)

        let sharedDirectory = VZSharedDirectory(url: directoryURL, readOnly: readOnly)
        let singleShare = VZSingleDirectoryShare(directory: sharedDirectory)

        let device = VZVirtioFileSystemDeviceConfiguration(tag: tag)
        device.share = singleShare

        return device
    }
}
