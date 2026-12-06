use super::*;
use std::{fs, time::Duration};

#[tokio::test]
async fn download_decoder_preserves_concatenated_frames_and_checks_the_last_frame() {
    use std::io::{Read, Write};

    let plain = vec![b'x'; 3 * 1024 * 1024 + 7];
    let mut encoder = zstd::stream::Encoder::new(Vec::new(), 1).unwrap();
    encoder.include_checksum(true).unwrap();
    encoder.write_all(&plain).unwrap();
    let frame = encoder.finish().unwrap();
    for fault in ["none", "truncated", "checksum", "invalid-header"] {
        let mut compressed = [frame.as_slice(), frame.as_slice()].concat();
        if fault == "truncated" {
            compressed.pop();
        } else if fault == "checksum" {
            *compressed.last_mut().unwrap() ^= 1;
        } else if fault == "invalid-header" {
            compressed[0] ^= 1;
        }
        let mut decoder = archive::DownloadDecoder::new(tempfile::tempfile().unwrap()).unwrap();
        let mut written = Ok(());
        for chunk in compressed.chunks(7) {
            written = decoder.write(bytes::Bytes::copy_from_slice(chunk)).await;
            if written.is_err() {
                break;
            }
        }
        let result = match written {
            Ok(()) => decoder.finish().await,
            Err(error) => Err(error),
        };
        if fault == "none" {
            let mut actual = Vec::new();
            result.unwrap().read_to_end(&mut actual).unwrap();
            assert_eq!(actual, [plain.as_slice(), plain.as_slice()].concat());
        } else {
            assert!(result.is_err(), "accepted {fault} frame");
        }
    }
}

#[tokio::test]
async fn download_decoder_reports_buffered_and_full_write_failures() {
    // A read-only output accepts buffered bytes but must fail before returning
    // a decoded file, including when the final buffer is the only output.
    for size in [7, 2 * 1024 * 1024 + 7] {
        let plain = vec![b'x'; size];
        let compressed = zstd::stream::encode_all(plain.as_slice(), 1).unwrap();
        let output = tempfile::NamedTempFile::new().unwrap();
        let mut decoder =
            archive::DownloadDecoder::new(fs::File::open(output.path()).unwrap()).unwrap();
        let result = match decoder.write(compressed.into()).await {
            Ok(()) => decoder.finish().await,
            Err(error) => Err(error),
        };
        assert!(result.is_err(), "lost output failure for {size} bytes");
    }
}

#[tokio::test]
#[cfg(unix)]
async fn download_decoder_overlaps_output_with_bounded_input_and_cancels_pending_finish() {
    use std::{io::Read, os::fd::FromRawFd};

    // A real pipe holds output back independently of decoding or network speed.
    // Its capacity is smaller than one decoded output batch.
    let mut descriptors = [-1; 2];
    assert_eq!(unsafe { libc::pipe(descriptors.as_mut_ptr()) }, 0);
    let mut reader = unsafe { fs::File::from_raw_fd(descriptors[0]) };
    let output = unsafe { fs::File::from_raw_fd(descriptors[1]) };
    let plain = vec![b'x'; 3 * 1024 * 1024];
    let chunk = bytes::Bytes::from(zstd::stream::encode_all(plain.as_slice(), 1).unwrap());
    let mut decoder = archive::DownloadDecoder::new(output).unwrap();
    tokio::time::timeout(Duration::from_secs(5), decoder.write(chunk.clone()))
        .await
        .expect("input waited for blocked output")
        .unwrap();
    // Wait for the worker to reach the blocked file write.
    let mut reader = tokio::task::spawn_blocking(move || {
        reader.read_exact(&mut [0]).unwrap();
        reader
    })
    .await
    .unwrap();
    for _ in 0..2 {
        tokio::time::timeout(Duration::from_secs(5), decoder.write(chunk.clone()))
            .await
            .expect("queued input waited for blocked output")
            .unwrap();
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(100), decoder.write(chunk))
            .await
            .is_err(),
        "blocked decoder accepted unbounded queued input"
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(100), decoder.finish())
            .await
            .is_err(),
        "decoder finished while output was blocked"
    );
    // Closing the download discards queued work. Once the current write can
    // finish, the worker must close its file without another input or EOF marker.
    let drained = tokio::task::spawn_blocking(move || reader.read_to_end(&mut Vec::new()).unwrap());
    let remaining = tokio::time::timeout(Duration::from_secs(5), drained)
        .await
        .expect("decoder retained its output after cancellation")
        .unwrap();
    assert!(
        remaining + 1 < plain.len(),
        "decoder kept decoding after cancellation"
    );
}

#[test]
#[cfg(unix)]
fn package_guest_uses_the_existing_strict_fields() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("package-info");
    let (os, architecture) = consumer_platform().unwrap().os_architecture();
    let original = format!(
        "source_commit={}\nprofile=debug\nplatform={os}-{architecture}\nminimum_runtime=2.34\nguest_compatibility=v1\nguest_repository={}\nguest_discovery_tag=compat-v1\n",
        "a".repeat(40),
        guest_oci::REPOSITORY
    );
    fs::write(&path, &original).unwrap();
    assert!(PackageGuest::read(&path, PackageUse::NewTarget).is_ok());
    for libc in ["glibc", "musl"] {
        fs::write(&path, format!("{original}libc={libc}\n")).unwrap();
        let expected = libc != "musl" || os == "linux";
        assert_eq!(
            PackageGuest::read(&path, PackageUse::NewTarget).is_ok(),
            expected
        );
    }
    for bad in [
        original.replace("compat-v1", "compat-v2"),
        original.replace(guest_oci::REPOSITORY, "example.test/guest"),
        original.replace("guest_compatibility=v1", "guest_compatibility=../v1"),
        format!("{original}guest_compatibility=v1\n"),
        format!("{original}unknown=field\n"),
        original.replace("guest_discovery_tag=compat-v1\n", ""),
        format!("{original}libc=unknown\n"),
        format!("{original}libc=musl\nlibc=glibc\n"),
    ] {
        fs::write(&path, bad).unwrap();
        for usage in [
            PackageUse::NewTarget,
            PackageUse::Installed,
            PackageUse::CurrentHost,
        ] {
            assert!(PackageGuest::read(&path, usage).is_err());
        }
    }
}

#[test]
#[cfg(windows)]
fn portable_guest_metadata_is_available_without_a_windows_backend() {
    assert!(consumer_platform().is_err());
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("package-info");
    fs::write(&path, format!("source_commit={}\nprofile=debug\nplatform=linux-amd64\nminimum_runtime=2.34\nguest_compatibility=v1\nguest_repository={}\nguest_discovery_tag=compat-v1\n", "a".repeat(40), guest_oci::REPOSITORY)).unwrap();
    assert!(
        PackageGuest::read(&path, PackageUse::NewTarget)
            .unwrap_err()
            .to_string()
            .contains("unsupported guest consumer platform")
    );
    assert!(guest_oci::sha256_hex(&format!("sha256:{}", "a".repeat(64))).is_ok());
}

#[test]
#[cfg(target_os = "linux")]
fn package_guest_allows_only_known_installed_runsc_pins() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("package-info");
    let (os, architecture) = consumer_platform().unwrap().os_architecture();
    let base = format!(
        "source_commit=99b0e98ac3b1ef0ddfdccfeb98eddea782d5bee3\nprofile=production\nplatform={os}-{architecture}\nminimum_runtime=2.39\nguest_compatibility=v1\nguest_repository={}\nguest_discovery_tag=compat-v1\n",
        guest_oci::REPOSITORY
    );
    let previous_version = "release-20261005.0-safeyolo.2";
    let previous_source =
        "https://github.com/google/gvisor/commit/97e8e896904cb364319cd9758241d3f0bd27a6f4";
    let patched_version = "release-20261109.0-safeyolo.1";
    let patched_source =
        "https://github.com/google/gvisor/commit/a0e6be6fb5e03d8ebea13592f36a097c7e9a41b9";
    let current_only_version = "release-20261005.0-safeyolo.1";
    for (version, source, target_allowed, installed_allowed) in [
        (current_only_version, previous_source, false, false),
        (previous_version, previous_source, false, true),
        (patched_version, patched_source, true, true),
    ] {
        let metadata =
            format!("{base}runsc_version={version}\nrunsc_source={source}\nrunsc_origin=bundled\n");
        fs::write(&path, &metadata).unwrap();
        assert_eq!(
            PackageGuest::read(&path, PackageUse::NewTarget).is_ok(),
            target_allowed
        );
        assert_eq!(
            PackageGuest::read(&path, PackageUse::Installed).is_ok(),
            installed_allowed
        );
        let current = PackageGuest::read(&path, PackageUse::CurrentHost).unwrap();
        assert_eq!(current.current_only_runtime, !installed_allowed);
        for bad in [
            metadata.replace(source, "https://example.test/runsc"),
            metadata.replace("runsc_origin=bundled", "runsc_origin=system"),
            metadata.replace(&format!("runsc_source={source}\n"), ""),
            metadata.replace("profile=production", "profile=unknown"),
            metadata.replace("source_commit=99b", "source_commit=xyz"),
            metadata.replace(version, "release-unknown"),
        ] {
            fs::write(&path, bad).unwrap();
            for usage in [
                PackageUse::NewTarget,
                PackageUse::Installed,
                PackageUse::CurrentHost,
            ] {
                assert!(PackageGuest::read(&path, usage).is_err());
            }
        }
    }
    for (version, source) in [
        (current_only_version, patched_source),
        (previous_version, patched_source),
        (patched_version, previous_source),
    ] {
        fs::write(
            &path,
            format!("{base}runsc_version={version}\nrunsc_source={source}\nrunsc_origin=bundled\n"),
        )
        .unwrap();
        for usage in [
            PackageUse::NewTarget,
            PackageUse::Installed,
            PackageUse::CurrentHost,
        ] {
            assert!(PackageGuest::read(&path, usage).is_err());
        }
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use crate::guest_oci::ConsumerPlatform;
    use std::io::{Seek, Write};
    use std::os::unix::fs::symlink;
    #[test]
    fn darwin_layout_decodes_images_and_rejects_links_and_truncated_frames() {
        // Linux GNU tar exercises the archive/layout branch; this is not an APFS witness.
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("source");
        fs::create_dir(&source).unwrap();
        fs::write(source.join("Image"), "kernel fixture").unwrap();
        let initramfs: Vec<u8> = (0..384 * 1024 + 7).map(|n| (n % 251) as u8).collect();
        fs::write(source.join("initramfs.cpio.gz"), &initramfs).unwrap();
        let mut image = fs::File::create(source.join("rootfs-base.ext4")).unwrap();
        image.seek(std::io::SeekFrom::Start(1024 * 1024)).unwrap();
        image.write_all(b"end").unwrap();
        for fault in ["none", "truncated", "link"] {
            if fault == "link" {
                fs::remove_file(source.join("Image")).unwrap();
                symlink("rootfs-base.ext4", source.join("Image")).unwrap();
            }
            let tar = std::process::Command::new("tar")
                .args(["--format=pax", "--sparse", "-C"])
                .arg(&source)
                .args(["-cf", "-", "Image", "initramfs.cpio.gz", "rootfs-base.ext4"])
                .output()
                .unwrap();
            assert!(tar.status.success());
            let input = temp.path().join("archive.zst");
            let mut encoder = zstd::stream::Encoder::new(Vec::new(), 1).unwrap();
            encoder.include_checksum(true).unwrap();
            encoder.write_all(&tar.stdout).unwrap();
            let mut encoded = encoder.finish().unwrap();
            if fault == "truncated" {
                // Tar has all its bytes; the decoder must still check the frame end.
                encoded.pop();
            }
            fs::write(&input, encoded).unwrap();
            let destination = temp.path().join(format!("prepared-{fault}"));
            let result = archive::prepare(
                fs::File::open(&input).unwrap(),
                None,
                &destination,
                ConsumerPlatform::DarwinArm64,
                Mapping::for_bases(100000, 100000),
                &mut crate::DirectCommands,
                None,
            );
            if fault != "none" {
                assert!(result.is_err());
                assert!(!destination.exists());
            } else {
                result.unwrap();
                assert_eq!(
                    fs::read_to_string(destination.join("Image")).unwrap(),
                    "kernel fixture"
                );
                assert_eq!(
                    fs::read(destination.join("initramfs.cpio.gz")).unwrap(),
                    initramfs
                );
                assert_eq!(
                    destination
                        .join("rootfs-base.ext4")
                        .metadata()
                        .unwrap()
                        .len(),
                    1024 * 1024 + 3
                );
            }
            assert!(fs::read_dir(temp.path()).unwrap().all(|entry| {
                !entry
                    .unwrap()
                    .file_name()
                    .as_encoded_bytes()
                    .starts_with(b"extract-")
            }));
        }
    }
}
