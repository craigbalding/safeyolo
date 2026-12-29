"""Prepare only a disposable copy of the official Debian ARM64 NoCloud disk.

Run on Linux with qemu-img and debugfs. No mount, guest root or host root is
needed. Keep the source image and its verified checksum separately.
"""

import argparse
import json
import struct
import subprocess
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("qcow2", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    disk = args.output / "debian.raw"
    root = args.output / "root.ext4"
    subprocess.run(
        ["qemu-img", "convert", "-f", "qcow2", "-O", "raw", str(args.qcow2), str(disk)],
        check=True,
    )
    with disk.open("rb") as source:
        source.seek(512)
        header = source.read(512)
        if header[:8] != b"EFI PART":
            raise ValueError("The official image must have a GPT partition table")
        table_lba = struct.unpack_from("<Q", header, 72)[0]
        count, size = struct.unpack_from("<II", header, 80)
        source.seek(table_lba * 512)
        table = source.read(count * size)
        # This experiment uses partition 1 of the named official image only.
        first, last = struct.unpack_from("<QQ", table, 32)
        offset, length = first * 512, (last - first + 1) * 512
        source.seek(offset)
        with root.open("wb") as destination:
            remaining = length
            while remaining:
                data = source.read(min(remaining, 1024 * 1024))
                if not data:
                    raise ValueError("The root partition is truncated")
                if data.strip(b"\0"):
                    destination.write(data)
                else:
                    destination.seek(len(data), 1)
                remaining -= len(data)
            destination.truncate(length)

    def debugfs(command):
        return subprocess.run(
            ["debugfs", "-w", "-R", command, str(root)],
            check=True,
            text=True,
            capture_output=True,
        ).stdout

    grub = debugfs("cat /boot/grub/grub.cfg")
    grub = grub.replace("set timeout=5", "set timeout=0")
    grub = grub.replace(" ro ", " rw console=hvc0 systemd.firstboot=no ")
    (args.output / "grub.cfg").write_text(grub)
    service = args.output / "research-guest.service"
    service.write_text(
        "[Unit]\nDescription=Disposable research guest boot probe\n"
        "After=local-fs.target\n[Service]\nType=oneshot\n"
        "ExecStart=/usr/local/sbin/research-guest\n"
        "[Install]\nWantedBy=multi-user.target\n"
    )
    commands = [
        "rm /boot/grub/grub.cfg",
        f"write {args.output / 'grub.cfg'} /boot/grub/grub.cfg",
        f"write {service} /etc/systemd/system/research-guest.service",
        f"write {Path(__file__).with_name('boot-proof.sh').resolve()} /usr/local/sbin/research-guest",
        "set_inode_field /usr/local/sbin/research-guest mode 0100755",
        "symlink /etc/systemd/system/multi-user.target.wants/research-guest.service /etc/systemd/system/research-guest.service",
    ]
    log = []
    for command in commands:
        log.append({"command": command, "output": debugfs(command)})
    (args.output / "provisioning.json").write_text(json.dumps(log, indent=2) + "\n")
    subprocess.run(["e2fsck", "-fn", str(root)], check=True)
    with root.open("rb") as source, disk.open("r+b") as destination:
        destination.seek(offset)
        while data := source.read(1024 * 1024):
            destination.write(data)
    print(json.dumps({"disk": str(disk), "root_offset": offset, "root_bytes": length}))


if __name__ == "__main__":
    main()
