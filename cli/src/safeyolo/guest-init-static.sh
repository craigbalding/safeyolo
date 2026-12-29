#!/bin/bash
#
# SafeYolo guest-init -- STATIC phase.
#
# Runs the setup that is identical across every run of this agent and
# therefore snapshottable: network bring-up, VirtioFS mounts, CA trust,
# sshd, ipv6 disable, VM-IP discovery. Does NOT touch per-run state
# (agent.env, instructions, agent_token, remount ro, agent launch) --
# those live in guest-init-per-run.
#
# Invoked by /safeyolo/guest-init (orchestrator) before the per-run-go
# gate. On restore, this script has already executed into snapshotted
# memory and is never re-entered; the orchestrator wakes up in the
# gate-wait and proceeds to per-run.
#
set -e
export DEBIAN_FRONTEND=noninteractive

echo "[static start] pid=$$" > /dev/console 2>/dev/null || true

# --------------------------------------------------------------------------
# Hostname -- set to agent name so `hostname`, the shell prompt, syslog,
# and sshd all identify the guest correctly. Runs pre-snapshot so the
# hostname lands in the captured memory state and restores along with
# everything else.
# --------------------------------------------------------------------------
_agent_name=""
if [ -f /safeyolo/agent-name ]; then
    _agent_name=$(< /safeyolo/agent-name) 2>/dev/null || _agent_name=""
    if [ -n "$_agent_name" ]; then
        hostname "$_agent_name" 2>/dev/null || true
        echo "$_agent_name" > /etc/hostname 2>/dev/null || true
    fi
fi

# --------------------------------------------------------------------------
# 0. Remove attack-surface device nodes
#
# gVisor's default /dev includes /dev/net/tun and /dev/fuse, both of
# which a captured agent would reach for: /dev/net/tun lets it create
# a userspace TUN interface and forge L3 packets (bypassing our
# firewall rules at the veth layer); /dev/fuse lets it mount an
# attacker-controlled filesystem inside the container. Neither is
# needed for any legitimate agent workflow, so delete the nodes
# before dropping to agent-user context. We run as root at this
# point (pre-per-run) with CAP_MKNOD + CAP_DAC_OVERRIDE, which is
# sufficient to unlink.
rm -f /dev/net/tun /dev/fuse 2>/dev/null || true
rmdir /dev/net 2>/dev/null || true

# Standard /dev symlinks -- normally created by udev or systemd-tmpfiles
# at boot, but this VM uses a minimal init with neither. Without these,
# programs that write to /dev/stderr (curl, bash redirections, etc.) fail.
# Standard /dev symlinks -- normally created by udev or systemd-tmpfiles
# at boot, but this VM uses a minimal init with neither. gVisor already
# provides these; only create if missing.
[ -e /dev/fd ]     || ln -s /proc/self/fd /dev/fd
[ -e /dev/stdin ]  || ln -s /proc/self/fd/0 /dev/stdin
[ -e /dev/stdout ] || ln -s /proc/self/fd/1 /dev/stdout
[ -e /dev/stderr ] || ln -s /proc/self/fd/2 /dev/stderr

# --------------------------------------------------------------------------
# 1. Networking (static IP from config share)
# --------------------------------------------------------------------------
ip link set lo up

# Source network.env unconditionally. The guest uses GUEST_IP and GATEWAY_IP
# to configure eth0 on runtimes that expose one, and AGENT_IP for the
# per-agent attribution address on loopback.
if [ -f /safeyolo/network.env ]; then
    . /safeyolo/network.env
fi

# Add the agent's unique IP to loopback. This is the same IP that
# appears in mitmproxy flows, logs, and the agent map -- giving the
# operator a consistent per-agent identity inside and outside the
# sandbox.
#
# On gVisor the sandbox's netstack imports the enclosing netns's
# loopback, so by the time this script runs the agent IP is already
# present (setup_networking in platform/linux.py adds it host-side
# before runsc create). Re-adding yields "RTNETLINK: File exists"
# and, under set -e, kills guest-init before it can reach per-run —
# observed as an empty sandbox with a one-line boot.log. Guard
# against the re-add the same way the eth0 block does below.
if [ -n "${AGENT_IP:-}" ] \
   && ! ip -4 addr show lo 2>/dev/null | grep -qE "inet ${AGENT_IP}/"; then
    ip addr add "${AGENT_IP}/32" dev lo
fi

# /etc/hosts -- map both the requested name and the runtime hostname. gVisor
# supplies `safeyolo-<name>` in the OCI spec and may reject a later hostname(2)
# change, while macOS accepts the bare requested name. sudo must resolve the
# value the kernel actually kept on either platform.
_runtime_hostname=$(hostname 2>/dev/null || echo "")
for _hostname_alias in "$_agent_name" "$_runtime_hostname"; do
    if [ -n "$_hostname_alias" ] \
       && ! grep -qE "^[[:space:]]*[^#]*[[:space:]]${_hostname_alias}([[:space:]]|$)" /etc/hosts 2>/dev/null; then
        printf '%s %s\n' "${AGENT_IP:-127.0.1.1}" "$_hostname_alias" >> /etc/hosts
    fi
done

if ip link show eth0 >/dev/null 2>&1; then
    # On gVisor the sandbox inherits eth0 fully configured from the netns
    # (UP, IP assigned, default route) -- bringing it up here would just
    # EPERM, and set -e would kill the script. Detect that and skip.
    # On the macOS microVM path the guest kernel sees a bare interface
    # and we have to configure it ourselves; failure here IS a bug and
    # should propagate (no `|| true` masking).
    if ! ip -4 addr show eth0 | grep -qE "inet ${GUEST_IP}/"; then
        ip link set eth0 up
        ip addr add ${GUEST_IP}/24 dev eth0
        ip route add default via ${GATEWAY_IP}
    fi
fi

# --------------------------------------------------------------------------
# 2. Mount VirtioFS shares (workspace, host config dirs/files)
#
# On macOS (VZ microVM), VirtioFS is the mount mechanism -- failure is
# fatal. On Linux (gVisor), the OCI spec handles mounts via bind. Detect by
# checking if /workspace is already mounted (OCI bind-mounts appear
# before init runs). Keep that decision for all shares: mounting the VZ
# workspace must not suppress failures on the remaining shares.
# --------------------------------------------------------------------------
needs_virtiofs_mount=1
if mountpoint -q /workspace 2>/dev/null; then
    needs_virtiofs_mount=0
fi

[ -d /workspace ] || mkdir -p /workspace
if [ "$needs_virtiofs_mount" = 1 ]; then
    mount -t virtiofs workspace /workspace
fi

# KFENCE's enabled flag and counters describe the running kernel. Keep a
# failed diagnostic mount visible without preventing ordinary guest startup.
if [ "$needs_virtiofs_mount" = 1 ] && [ -d /sys/module/kfence ]; then
    if ! mountpoint -q /sys/kernel/debug; then
        { mkdir -p /sys/kernel/debug &&
            mount -t debugfs -o nosuid,nodev,noexec debugfs /sys/kernel/debug; } ||
            echo "KFENCE runtime statistics unavailable: debugfs mount failed" >&2
    fi
fi

# Status share -- writable channel for guest→host signals (vm-status,
# per-run-started, etc.). Separate from /safeyolo so the config share
# can be read-only.
[ -d /safeyolo-status ] || mkdir -p /safeyolo-status
if [ "$needs_virtiofs_mount" = 1 ]; then
    mount -t virtiofs status /safeyolo-status
fi

# Persistent /home/agent -- must mount before the host-config-mount
# loop, SSH key drop, install block, and host-files copy so writes
# from each land in the host-side mount (~/.safeyolo/agents/<name>/
# home/) rather than the ephemeral rootfs. MISE_DATA_DIR is
# $HOME/.mise (see /etc/profile.d/mise.sh + vsock-term), so mise
# installs persist here too. Seed missing /etc/skel entries without replacing
# anything already written by a host setup script or the operator.
[ -d /home/agent ] || mkdir -p /home/agent
if [ "$needs_virtiofs_mount" = 1 ]; then
    mount -t virtiofs home /home/agent
fi
if [ -d /etc/skel ]; then
    # `cp -r` (not `-a`) -- VirtioFS on VZ rejects utimes, which makes
    # `cp -a`'s timestamp-preserve step fail, and `set -e` takes PID 1
    # down with it (kernel panic "Attempted to kill init"). Timestamps
    # on skel dotfiles aren't load-bearing. Copy as agent so newly seeded
    # files have the right ownership on both Linux bind mounts and VZ
    # VirtioFS. Globs cover ordinary and hidden skeleton entries.
    seed_home='
        for source in /etc/skel/* /etc/skel/.[!.]* /etc/skel/..?*; do
            [ -e "$source" ] || [ -L "$source" ] || continue
            name=${source##*/}
            [ -e "/home/agent/$name" ] || [ -L "/home/agent/$name" ] ||
                cp -r "$source" "/home/agent/$name"
        done
    '
    # setpriv avoids a PAM session just to copy files. Probe the same identity
    # and environment options so older/custom images retain the su route.
    if command -v setpriv >/dev/null 2>&1 \
       && setpriv --reuid=agent --regid=agent --init-groups --reset-env true >/dev/null 2>&1; then
        setpriv --reuid=agent --regid=agent --init-groups --reset-env /bin/sh -c "$seed_home"
    else
        su agent -c "$seed_home"
    fi
fi

# Host config directory mounts (e.g., ~/.claude → /home/agent/.claude)
if [ -f /safeyolo/host-mounts ]; then
    while IFS=: read -r tag guest_path; do
        [ -z "$tag" ] && continue
        mkdir -p "$guest_path"
        if [ "$needs_virtiofs_mount" = 1 ]; then
            mount -t virtiofs "$tag" "$guest_path"
        fi
        # No chown: on gVisor the userns map (container uid 1000 →
        # host operator uid) already presents host-owned files as
        # agent-owned; on macOS VZ VirtioFS maps ownership at the FS
        # layer (verified: /home/agent/.safeyolo-hooks reads+writes
        # as agent without any chown). chown on VirtioFS fails anyway.
    done < /safeyolo/host-mounts
fi

# Dedicated Virtio-blk ext4 data disks (macOS VZ only)
if [ "$needs_virtiofs_mount" = 1 ] && [ -f /safeyolo/block-mounts ]; then
    while IFS=: read -r disk_id guest_path; do
        [ -z "$disk_id" ] && continue
        dev=""
        for serial_file in /sys/block/vd*/serial; do
            [ -r "$serial_file" ] || continue
            if [ "$(< "$serial_file")" = "$disk_id" ]; then
                dev="/dev/${serial_file#/sys/block/}"
                dev="${dev%/serial}"
                break
            fi
        done
        if [ -z "$dev" ] || [ ! -b "$dev" ]; then
            echo "guest-init: block disk $disk_id for $guest_path not found" >&2
            exit 1
        fi
        mkdir -p "$guest_path"
        if ! mount_err=$(mount -t ext4 -o noatime,discard "$dev" "$guest_path" 2>&1) \
           && ! mount_err=$(mount -t ext4 -o noatime "$dev" "$guest_path" 2>&1); then
            # Only format a truly blank image (exact 2048 zero bytes, covering
            # MBR/GPT headers and the ext4 superblock at offset 1024). Never wipe
            # a populated disk on a transient mount error or failed od read.
            if ! raw_head=$(od -v -An -tx1 -N 2048 "$dev"); then
                echo "guest-init: could not inspect block disk $disk_id ($dev) for $guest_path" >&2
                exit 1
            fi
            hex_head=${raw_head//[[:space:]]/}
            if [ "${#hex_head}" -ne 4096 ] || [ -n "${hex_head//0/}" ]; then
                echo "guest-init: refusing to format non-blank block disk $disk_id ($dev) for $guest_path (mount failed: $mount_err)" >&2
                exit 1
            fi
            mkfs_bin=$(PATH="$PATH:/sbin:/usr/sbin" command -v mkfs.ext4 || true)
            if [ -z "$mkfs_bin" ]; then
                echo "guest-init: mkfs.ext4 is missing; cannot format blank block disk $disk_id ($dev)" >&2
                exit 1
            fi
            "$mkfs_bin" -F -q -E lazy_itable_init=1 "$dev"
            mount -t ext4 -o noatime,discard "$dev" "$guest_path" 2>/dev/null ||
                mount -t ext4 -o noatime "$dev" "$guest_path"
            chown agent:agent "$guest_path"
        fi
    done < /safeyolo/block-mounts
fi

# Host mounts can replace /etc/ssh, so resolve its marker and keys only after
# mounting. Overlap generation in that final directory with CA setup. Join
# before starting sshd or completing static init, including before a snapshot.
ssh_keygen_pid=
if command -v ssh-keygen >/dev/null 2>&1 \
   && [ ! -e /etc/ssh/.safeyolo-host-keys-generated ]; then
    # Repair old base images containing shared keys before generating keys
    # local to this agent's overlay or operator-selected mount.
    rm -f /etc/ssh/ssh_host_*_key /etc/ssh/ssh_host_*_key.pub 2>/dev/null || true
    ssh-keygen -A >/dev/null 2>&1 &
    ssh_keygen_pid=$!
    # A failed static setup must not leave key generation running behind it.
    trap 'kill "$ssh_keygen_pid" 2>/dev/null || true; wait "$ssh_keygen_pid" 2>/dev/null || true' EXIT
fi

# --------------------------------------------------------------------------
# 3. Trust SafeYolo CA certificate (idempotent)
#
# Debian images already contain their configured system trust. A fresh Linux
# overlay loses only the instance CA addition on stop. Add that CA to the
# prepared bundle and index it without rescanning every distro certificate.
# Existing SafeYolo entries (including rotations and incomplete prior setup)
# and custom update hooks still use the distro updater. VZ's retained overlay
# follows that path, so image/configuration changes are not hidden by reuse.
# The destination can be a read-only bind; matching bytes alone are not proof
# that the bundle trusts the instance CA.
# --------------------------------------------------------------------------
SY_CERT_SRC=/safeyolo/mitmproxy-ca-cert.pem
SY_CERT_DST=/usr/local/share/ca-certificates/safeyolo.crt
SY_CERT_DIR=/etc/ssl/certs
SY_BUNDLE=$SY_CERT_DIR/ca-certificates.crt
SY_PEM=$SY_CERT_DIR/safeyolo.pem
SY_CA_REPAIR=$SY_CERT_DIR/.safeyolo-ca-repair-needed
index_instance_ca() {
    local hash index=0
    hash=$(openssl x509 -in "$SY_CERT_DST" -noout -subject_hash) || return 1
    [[ "$hash" =~ ^[0-9a-fA-F]{8}$ ]] || return 1
    # Keep existing collision entries. A dangling link needs distro repair
    # before CApath lookup can reach the new certificate.
    while [ -e "$SY_CERT_DIR/$hash.$index" ] || [ -L "$SY_CERT_DIR/$hash.$index" ]; do
        [ -e "$SY_CERT_DIR/$hash.$index" ] || return 1
        index=$((index + 1))
    done
    ln -s safeyolo.pem "$SY_CERT_DIR/$hash.$index"
}
if [ -f "$SY_CERT_SRC" ]; then
    if [ ! -f "$SY_CERT_DST" ] || ! cmp -s "$SY_CERT_SRC" "$SY_CERT_DST"; then
        install -m 644 "$SY_CERT_SRC" "$SY_CERT_DST"
    fi
    SY_CA_READY=0
    if [ -f /etc/debian_version ] && [ -s "$SY_BUNDLE" ] \
       && [ ! -e "$SY_PEM" ] && [ ! -L "$SY_PEM" ] \
       && [ ! -e "$SY_CA_REPAIR" ] && [ ! -L "$SY_CA_REPAIR" ] \
       && SY_CA_HOOKS=$(run-parts --test /etc/ca-certificates/update.d 2>/dev/null) \
       && [ -z "$SY_CA_HOOKS" ] && command -v openssl >/dev/null 2>&1; then
        if SY_CA_TEMP=$(mktemp "$SY_BUNDLE.XXXXXX") \
           && { cat "$SY_BUNDLE" && printf '\n' && cat "$SY_CERT_DST" && printf '\n'; } > "$SY_CA_TEMP" \
           && chmod 644 "$SY_CA_TEMP" \
           && ln -s "$SY_CERT_DST" "$SY_PEM" \
           && index_instance_ca \
           && mv -f "$SY_CA_TEMP" "$SY_BUNDLE"; then
            SY_CA_READY=1
            SY_CA_TEMP=
        fi
        # The distro updater repairs a partial index or failed bundle commit.
        [ -z "$SY_CA_TEMP" ] || rm -f "$SY_CA_TEMP" || true
    fi
    if [ "$SY_CA_READY" = 0 ]; then
        # Debian otherwise skips rehash when only certificate bytes changed,
        # or a prior attempt left the named entry without a complete index.
        if [ -f /etc/debian_version ]; then
            # Record unfinished repair before removing its named entry. A
            # failure or interruption must not admit the stale bundle as fresh.
            touch "$SY_CA_REPAIR"
            rm -f "$SY_PEM" 2>/dev/null || true
        fi
        if ! update-ca-certificates >/dev/null 2>&1; then
            echo "[static] WARNING: update-ca-certificates failed" > /dev/console 2>/dev/null || true
        elif [ -f /etc/debian_version ]; then
            rm -f "$SY_CA_REPAIR" 2>/dev/null || true
        fi
    fi
fi

# --------------------------------------------------------------------------
# 4. SSH server and agent authorized keys
# --------------------------------------------------------------------------
if [ -f /safeyolo/authorized_keys ]; then
    mkdir -p /home/agent/.ssh
    cp /safeyolo/authorized_keys /home/agent/.ssh/authorized_keys
    chown -R agent:agent /home/agent/.ssh
    chmod 700 /home/agent/.ssh
    chmod 600 /home/agent/.ssh/authorized_keys

    # Also stage the operator's key for root so `safeyolo agent shell
    # --root` reaches guest root. `PermitRootLogin prohibit-password`
    # is the Debian default and permits pubkey; `usermod -p '*' root`
    # mirrors the agent-account unlock in install-guest-common.sh so
    # OpenSSH accepts pubkey auth against `!`-locked accounts on
    # Alpine (9.7+). Idempotent -- silent-fail on rootfs without
    # usermod. Runs each boot; the parallel build-time unlock in
    # install-guest-common.sh means new rootfs won't need this, but
    # already-built rootfs (which the operator asked us not to
    # rebuild) do.
    mkdir -p /root/.ssh
    cp /safeyolo/authorized_keys /root/.ssh/authorized_keys
    chown -R root:root /root/.ssh
    chmod 700 /root/.ssh
    chmod 600 /root/.ssh/authorized_keys
    usermod -p '*' root 2>/dev/null || true
fi

if [ -n "$ssh_keygen_pid" ]; then
    if wait "$ssh_keygen_pid"; then
        touch /etc/ssh/.safeyolo-host-keys-generated 2>/dev/null || true
    fi
    trap - EXIT
fi
# SSH host keys must be root-owned and 600. Keys from the rootfs
# tarball already have correct ownership, but ssh-keygen -A above
# creates new ones as the current user -- fix unconditionally.
# The glob may not match on runtimes where keygen failed (gVisor
# without /dev/random early in boot) -- check before chown/chmod.
#
# `chown root:root` on a file already owned by root fails with EPERM
# in a userns that lacks CAP_CHOWN over the file's original inode —
# set -e kills guest-init before per-run. Skip the chown when it
# would be a no-op; only invoke when the current owner differs.
ssh_host_keys=()
for keyfile in /etc/ssh/ssh_host_*_key; do
    [ -f "$keyfile" ] || continue
    # Static init runs as guest uid/gid 0. Bash can check both owners without
    # starting stat for each key, including through a user namespace.
    if [ ! -O "$keyfile" ] || [ ! -G "$keyfile" ]; then
        chown root:root "$keyfile" 2>/dev/null || true
    fi
    ssh_host_keys+=("$keyfile")
done
if [ "${#ssh_host_keys[@]}" -gt 0 ]; then
    chmod 600 "${ssh_host_keys[@]}" 2>/dev/null || true
fi

# Refresh guest-root support at boot so existing base images gain the current
# sudo shim and policy without requiring a rootfs rebuild. On gVisor the shim
# uses the sandbox's namespace capabilities; on a hardware microVM it delegates
# to the distro's setuid sudo binary. In both cases uid 0 remains guest-local.
if [ -x /usr/bin/sudo ] && [ -r /safeyolo/guest-sudo ]; then
    install -d -m 0755 /usr/local/bin /etc/sudoers.d
    install -m 0755 /safeyolo/guest-sudo /usr/local/bin/sudo
    printf '%s\n' \
        'agent ALL=(ALL) NOPASSWD:ALL' \
        'Defaults env_keep += "HTTP_PROXY HTTPS_PROXY http_proxy https_proxy NO_PROXY no_proxy SSL_CERT_FILE REQUESTS_CA_BUNDLE NODE_EXTRA_CA_CERTS"' \
        > /etc/sudoers.d/safeyolo-agent
    chmod 0440 /etc/sudoers.d/safeyolo-agent
fi

mkdir -p /run/sshd
# -e routes syslog messages to stderr, which we capture in sshd.log.
# Without it, auth failures go to syslog -- and custom rootfs images
# (Alpine, etc.) often have no syslog daemon, so diagnosing
# "Permission denied (publickey)" required rebuilding to add -e.
# Silent is worse than verbose here; the log file is per-agent and small.
/usr/sbin/sshd -D -e >/var/log/sshd.log 2>&1 &
echo "[static] sshd launched pid=$!" > /dev/console 2>/dev/null || true

# Restore classic same-uid ptrace semantics INSIDE the sandbox. Debian
# and Ubuntu ship Linux YAMA's `ptrace_scope=1` by default (parent-only
# attach). Inside a per-agent gVisor sandbox that policy is
# counterproductive: an agent trying to attach py-spy / rbspy / gdb /
# strace to a sibling process it owns hits EPERM even though the target
# is the same uid. The blast radius of relaxing this is the sandbox
# itself -- gVisor's sentry serves its own /proc/sys view, so this
# write does NOT touch the host's YAMA policy.
# Silent-fail so hosts / kernels without YAMA compiled in do not error.
sysctl -w net.ipv6.conf.all.disable_ipv6=1 kernel.yama.ptrace_scope=0 >/dev/null 2>&1 || true

# Stage guest-init-per-run into tmpfs so the orchestrator has something
# to exec after a restore. VirtioFS file reads are unreliable post-
# resume in this framework (stat works via cached dentry, but open+read
# may fail -- observed as exit 127 when exec'ing a /safeyolo/ path,
# which triggers a kernel panic in init). /run is tmpfs, part of the
# captured memory image, so the staged copy survives the save/restore
# round trip.
[ -d /run/safeyolo ] || mkdir -p /run/safeyolo
guest_run_files=()
if [ -f /safeyolo/guest-init-per-run ]; then
    guest_run_files+=(/safeyolo/guest-init-per-run)
fi
if [ -f /safeyolo/safeyolo-guest ]; then
    guest_run_files+=(/safeyolo/safeyolo-guest)
fi
if [ "${#guest_run_files[@]}" -gt 0 ]; then
    install -m 0755 "${guest_run_files[@]}" /run/safeyolo/
fi

# --------------------------------------------------------------------------
# 6. Seed /etc/environment from proxy.env + agent.env.
#
# Subsequent shells (login or otherwise) pick up HTTP_PROXY / SSL_CERT_FILE
# / etc. via pam_env. Under the host-script model there's no pre-snapshot
# agent install step here -- the host script populates /home/agent/
# .safeyolo-command, which takes care of first-run install work.
# --------------------------------------------------------------------------
if [ -f /safeyolo/proxy.env ]; then
    cp /safeyolo/proxy.env /etc/environment
fi
if [ -f /safeyolo/agent.env ]; then
    cat /safeyolo/agent.env >> /etc/environment
fi
if [ -f /etc/safeyolo-mise-environment ]; then
    cat /etc/safeyolo-mise-environment >> /etc/environment
fi
echo 'export HOME=/home/agent' >> /etc/environment

# VZ snapshots need the early vsock relay. On Linux the dedicated proxy
# directory is mounted at boot and per-run init owns the single listener.
if [ -z "${SAFEYOLO_RELAY_RUN_ID:-}" ] && [ ! -S /safeyolo/proxy/proxy.sock ] && [ -x /safeyolo/guest-proxy-forwarder ]; then
    setsid nohup /safeyolo/guest-proxy-forwarder >/dev/console 2>&1 </dev/null &
    echo "[static] started guest-proxy-forwarder (pid=$!)" > /dev/console 2>/dev/null || true
fi

echo "[static end] pid=$$" > /dev/console 2>/dev/null || true
