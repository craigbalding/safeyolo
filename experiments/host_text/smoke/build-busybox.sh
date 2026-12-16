#!/bin/bash
# Run in a fresh unpacked BusyBox 1.37.0 source directory, with Debian 13 GCC/glibc.
set -eu
make defconfig
sed -i -E '
s/^# CONFIG_(NOMMU|FEATURE_PREFER_APPLETS|FEATURE_SH_STANDALONE|FEATURE_SH_NOFORK|PIE) is not set/CONFIG_\1=y/
s|^CONFIG_BUSYBOX_EXEC_PATH=.*|CONFIG_BUSYBOX_EXEC_PATH="/bin/busybox"|
s/^CONFIG_(TC|INETD|SHA1_HWACCEL|SHA256_HWACCEL)=y/# CONFIG_\1 is not set/
' .config
yes '' | make oldconfig
make -j3 EXTRA_CFLAGS="-fPIE" EXTRA_LDFLAGS="-pie"
