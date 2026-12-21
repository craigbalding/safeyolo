# Upstream BusyBox on Hyperlight-Unikraft

The official amd64 build image is pinned by manifest digest in `smoke/upstream.sh`. Only its /busybox-root tree enters the inner initrd, plus empty mount directories. The build toolchain stays outside. The preview and comparison logs used verified OCI layers for that tree. See the [recipe](https://github.com/hyperlight-dev/hyperlight-unikraft/blob/822966a02c7e219f65ead28a472a80943d415b77/drivers/busybox.Dockerfile).

The [preview](upstream-preview.txt) passed, including toolkit.sh and negative cases. The [inventory and paired runs](upstream-compare.txt) show 401 names from busybox --list upstream and 27 locally. The upstream tree has 57 links in /bin. Links alone do not control access to compiled applets. Some commands require kernel features unavailable here. Test representative commands before advertising support.

With the QEMU environment and release smoke host from the experiment README, set PIE_BB and MUSL_LOADER to the small build and its loader. Use absolute paths.

```bash
bash smoke/upstream.sh "$PWD/upstream-root"
NOMMU_ONLY=1 bash smoke/make-image.sh "$PIE_BB" '' "$PWD/small.cpio"
export BUSYBOX_ROOT="$PWD/upstream-root" SMOKE_PROFILE=release
PREVIEW_SUITE=1 bash smoke/emulate.sh
COMPARE_CPIO="$PWD/small.cpio" bash smoke/emulate.sh
```

Each timing row contains image, case, microseconds through boot and cumulative microseconds through join. The timer starts before builder creation and excludes fixture preparation, post-run validation and teardown. Each run boots a new guest. Round zero warms the outer cache. The eight measured rounds alternate image order and verify exact output bytes.

| Image | Initrd bytes | Snippet median ms | Two-file edit median ms |
| --- | ---: | ---: | ---: |
| /tools.cpio upstream | 1652224 | 1240 | 1406 |
| /other.cpio small | 870400 | 884 | 836 |

These are QEMU TCG guest-clock readings with nested KVM. Neither absolute times nor ratios predict hardware performance. BusyBox version, configuration, loader and filesystem contents all differ. Repeat on native KVM before choosing a custom build for speed. Snapshot restore and sustained throughput remain unmeasured here.
