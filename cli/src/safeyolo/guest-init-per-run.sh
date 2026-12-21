#!/bin/bash
#
# SafeYolo guest-init -- PER-RUN phase.
#
# Runs after the /safeyolo/per-run-go gate, which the host opens either
# immediately (passthrough / restore) or after taking a snapshot (capture).
# Contains the state that must be re-applied every run, even when resuming
# a snapshot captured on a previous run:
#   - guest clock correction before launch and during VZ use
#   - VirtioFS readdir (host-side per-run files may be invisible to a
#     resumed guest until the directory is re-read)
#   - agent.env / proxy.env sourcing (agent_token, argv overrides,
#     auth env -- all per-run; the agent binary and mise itself are
#     baked into the rootfs at build time)
#   - instructions injection
#   - remount /safeyolo read-only and launch the agent
#
set -e
export DEBIAN_FRONTEND=noninteractive

echo "[per-run start] pid=$$" > /dev/console 2>/dev/null || true

# The orchestrator execs this script as PID 1. Use a separate process to set
# the limit on numeric PID 1, then read the same /proc/1 file that an agent
# shell reads later. Reapply after restore and before the host receives its
# ready marker. This does not depend on Bash's saved view of its own PID.
ensure_pid1_nofile() {
    _nofile_limit=65536
    if ! command -v prlimit >/dev/null 2>&1; then
        echo "FATAL: prlimit is required to establish PID 1 RLIMIT_NOFILE=${_nofile_limit}/${_nofile_limit}" >&2
        echo "[per-run fatal] prlimit is required for PID 1 RLIMIT_NOFILE" > /dev/console 2>/dev/null || true
        return 1
    fi
    if ! prlimit --pid 1 --nofile="${_nofile_limit}:${_nofile_limit}"; then
        echo "FATAL: unable to establish PID 1 RLIMIT_NOFILE=${_nofile_limit}/${_nofile_limit}" >&2
        echo "[per-run fatal] unable to establish PID 1 RLIMIT_NOFILE=${_nofile_limit}/${_nofile_limit}" > /dev/console 2>/dev/null || true
        return 1
    fi

    _nofile_soft=
    _nofile_hard=
    while read -r _limit_word1 _limit_word2 _limit_word3 _limit_soft _limit_hard _limit_unit; do
        if [ "$_limit_word1 $_limit_word2 $_limit_word3" = "Max open files" ]; then
            _nofile_soft=$_limit_soft
            _nofile_hard=$_limit_hard
            break
        fi
    done < "/proc/1/limits"
    if [ "$_nofile_soft" != "$_nofile_limit" ] || [ "$_nofile_hard" != "$_nofile_limit" ]; then
        echo "FATAL: PID 1 RLIMIT_NOFILE is ${_nofile_soft:-unknown}/${_nofile_hard:-unknown}; expected ${_nofile_limit}/${_nofile_limit}" >&2
        echo "[per-run fatal] PID 1 RLIMIT_NOFILE is ${_nofile_soft:-unknown}/${_nofile_hard:-unknown}; expected ${_nofile_limit}/${_nofile_limit}" > /dev/console 2>/dev/null || true
        return 1
    fi
    echo "[per-run rlimit] PID 1 RLIMIT_NOFILE=${_nofile_soft}/${_nofile_hard}" > /dev/console 2>/dev/null || true
    unset _nofile_limit _nofile_soft _nofile_hard
    unset _limit_word1 _limit_word2 _limit_word3 _limit_soft _limit_hard _limit_unit
}

# --------------------------------------------------------------------------
# 0. Initial clock check and restore fixups
# --------------------------------------------------------------------------
# VZ provides a guest-local RTC. The native helper checks that it advances
# before using it. Linux/gVisor already follows the host clock and must not
# gain a clock adjustment capability or a competing periodic correction.
GUEST_HELPER=/run/safeyolo/safeyolo-guest
if [ ! -x "$GUEST_HELPER" ]; then
    GUEST_HELPER=/safeyolo/safeyolo-guest
fi
CLOCK_SYNC_PID=
INCIDENT_OBSERVER_PID=
case "$(uname -r)" in
    *-gvisor) ;;
    *)
        "$GUEST_HELPER" clock-sync >/dev/console 2>&1 || true
        # nohup treats /dev/console as a terminal and redirects its output
        # to nohup.out. setsid detaches this child while keeping diagnostics
        # in the console log.
        setsid "$GUEST_HELPER" clock-sync watch >/dev/console 2>&1 </dev/null &
        CLOCK_SYNC_PID=$!
        setsid "$GUEST_HELPER" incident-observe >/dev/console 2>&1 </dev/null &
        INCIDENT_OBSERVER_PID=$!
        ;;
esac

stop_guest_clock() {
    if [ -n "${INCIDENT_OBSERVER_PID:-}" ]; then
        kill "$INCIDENT_OBSERVER_PID" 2>/dev/null || true
        INCIDENT_OBSERVER_PID=
    fi
    if [ -n "${CLOCK_SYNC_PID:-}" ]; then
        kill "$CLOCK_SYNC_PID" 2>/dev/null || true
        wait "$CLOCK_SYNC_PID" 2>/dev/null || true
        CLOCK_SYNC_PID=
    fi
}

# Invalidate VirtioFS readdir cache so per-run files the host wrote while
# the guest was paused/snapshotted become visible. Read of the directory
# is enough; content isn't used.
ls /safeyolo >/dev/null 2>&1 || true

if [ -f /safeyolo/vmcore/selected ]; then
    # A failed load leaves an explicit not-ready receipt and ordinary diagnosis
    # available. A saved capture choice alone is never a readiness observation.
    if ! "$GUEST_HELPER" vmcore prepare >/dev/console 2>&1; then
        echo '[per-run] vmcore capture is not ready; inspect agent diagnostics' > /dev/console
    fi
fi

# --------------------------------------------------------------------------
# 1. Configure environment
#
# We publish the env two ways so interactive shells find it regardless
# of whether the distro uses PAM:
#
#   /etc/environment        -- picked up by Debian/Ubuntu via pam_env.so
#                              when sshd's PAM stack runs. Alpine's sshd
#                              isn't PAM-linked so this file is inert
#                              there; we keep it for PAM distros and
#                              for tooling that reads it directly.
#   /etc/profile.d/safeyolo-proxy.sh -- sourced by /etc/profile on every
#                              bash-login shell (Debian, Alpine, Fedora,
#                              Arch all iterate /etc/profile.d/*.sh from
#                              /etc/profile). This is what makes
#                              `safeyolo agent shell <name>` interactive
#                              sessions pick up HTTP_PROXY etc. on
#                              non-PAM distros.
# --------------------------------------------------------------------------
if [ -f /safeyolo/proxy.env ]; then
    set -a; . /safeyolo/proxy.env; set +a
    cp /safeyolo/proxy.env /etc/environment
    install -D -m 0644 /safeyolo/proxy.env /etc/profile.d/safeyolo-proxy.sh
fi

if [ -f /safeyolo/agent.env ]; then
    set -a; . /safeyolo/agent.env; set +a
    cat /safeyolo/agent.env >> /etc/environment
    cat /safeyolo/agent.env >> /etc/profile.d/safeyolo-proxy.sh
fi

if [ -f /etc/safeyolo-mise-environment ]; then
    cat /etc/safeyolo-mise-environment >> /etc/environment
fi

echo 'export HOME=/home/agent' >> /etc/environment
echo 'export HOME=/home/agent' >> /etc/profile.d/safeyolo-proxy.sh

# --------------------------------------------------------------------------
# 1b. Guest-side proxy forwarder (localhost:8080 -> UDS or vsock)
#
# Bridges the agent's HTTP_PROXY target (a plain TCP listener the agent
# can reach via loopback) to the host-side SafeYolo proxy. Transport is
# UDS on Linux/gVisor (directory-mounted /safeyolo/proxy/proxy.sock, via
# gVisor --host-uds=open) or vsock on macOS (port 1080 on the VM helper).
#
# Linux relay observations go to the host-mounted status directory. Init
# continues while the forwarder binds and accepts connections.
# --------------------------------------------------------------------------
if [ -x /safeyolo/guest-proxy-forwarder ]; then
    if [ -n "${SAFEYOLO_RELAY_RUN_ID:-}" ]; then
        # Inherit the Linux boot log opened by PID 1 before dropping privileges.
        setsid nohup /safeyolo/guest-proxy-forwarder </dev/null &
    else
        setsid nohup /safeyolo/guest-proxy-forwarder >/dev/console 2>&1 </dev/null &
    fi
    echo "[per-run] started guest-proxy-forwarder (pid=$!)" > /dev/console 2>/dev/null || true
fi

# --------------------------------------------------------------------------
# 1c. Shell bridge: vsock:2220 -> 127.0.0.1:22 (sshd)
#
# Lets `safeyolo agent shell` reach sshd from the host when the VM has
# no network interface (macOS vsock mode). The host side of the bridge
# lives in safeyolo-vm's VSockShellBridge. Uses socat (1.8+ required
# for VSOCK-LISTEN); socat is a runtime dep of both the default base
# and any custom rootfs -- see contrib/ROOTFS_SCRIPT_GUIDE.md.
#
# Harmless on Linux-gVisor agents -- vsock is available but the host
# side doesn't listen, so no connections are ever accepted.
# --------------------------------------------------------------------------
if [ -x /safeyolo/guest-shell-bridge ]; then
    # Probe sshd reachability so failures are diagnosable from the host.
    (
      (echo > /dev/tcp/127.0.0.1/22) 2>/dev/null \
        && echo "[per-run] sshd reachable at 127.0.0.1:22" > /dev/console \
        || { echo "[per-run] WARNING sshd NOT reachable at 127.0.0.1:22" > /dev/console
             echo "[per-run] listening ports:" > /dev/console
             ss -tlnp 2>/dev/null | head -20 > /dev/console || netstat -tln 2>/dev/null | head -20 > /dev/console || true
             echo "[per-run] sshd.log tail:" > /dev/console
             tail -10 /var/log/sshd.log 2>/dev/null > /dev/console || true
             echo "[per-run] /etc/hosts.deny:" > /dev/console
             cat /etc/hosts.deny 2>/dev/null > /dev/console || true
             echo "[per-run] ip addr:" > /dev/console
             ip -o addr 2>/dev/null > /dev/console || ifconfig -a 2>/dev/null > /dev/console || true; }
    ) 2>/dev/null || true
    setsid nohup /safeyolo/guest-shell-bridge >/var/log/shell-bridge.log 2>&1 </dev/null &
    SB_PID=$!
    echo "[per-run] started guest-shell-bridge (pid=$SB_PID)" > /dev/console 2>/dev/null || true
    # This liveness diagnostic is not a readiness check. Let boot continue.
    (
        sleep 0.5
        if kill -0 "$SB_PID" 2>/dev/null; then
            echo "[per-run] guest-shell-bridge alive" > /dev/console
        else
            echo "[per-run] guest-shell-bridge EXITED; log:" > /dev/console
            cat /var/log/shell-bridge.log > /dev/console 2>/dev/null || true
        fi
    ) &
fi

# --------------------------------------------------------------------------
# 2. Agent API token (may rotate between runs -- always refresh)
# --------------------------------------------------------------------------
if [ -f /safeyolo/agent_token ]; then
    mkdir -p /app
    cp /safeyolo/agent_token /app/agent_token
    chmod 644 /app/agent_token
fi

# Start scheduling only after the snapshot gate, time/environment setup and
# credential refresh. Custom images may deliberately omit this integration.
if [ -r /usr/local/lib/safeyolo/scheduling.sh ]; then  # DOC: cli/src/safeyolo/agent_context/skills/safeyolo/references/scheduling.md
    . /usr/local/lib/safeyolo/scheduling.sh
    if "$GUEST_HELPER" retained-state startup-allowed >/dev/null 2>&1; then
        start_guest_schedulers
    else
        SCHEDULERS_AFTER_MAINTENANCE=1
    fi
else
    mkdir -p /var/log
    echo 'cron/at unsupported in this image: rebuild with the standard Debian scheduling tools' \
        >> /var/log/safeyolo-scheduling.log
    check_guest_schedulers() { :; }
    stop_guest_schedulers() { :; }
fi

# Capture uses persistent home after proxy/environment setup, before ordinary work.
# Restoration remains agent-assisted; failures stay discoverable without preventing recovery.
if [ -x /usr/local/bin/safeyolo-guest-state ]; then
    if "$GUEST_HELPER" retained-state start; then
        "$GUEST_HELPER" retained-state watch >> /var/log/safeyolo-guest-state.log 2>&1 &
    else
        echo 'Guest state needs attention; run safeyolo-guest-state status' >&2
    fi
fi

# --------------------------------------------------------------------------
# 3. Run user init hook (legacy; host script can write here too)
# --------------------------------------------------------------------------
# Git asks this helper for the current opaque GitHub gateway credential.
# Keep operator-installed helpers and never write a credential to Git config.
if command -v git >/dev/null 2>&1; then
    _safeyolo_git_helper='!/safeyolo/safeyolo-guest git-credential'
    if [ -x /run/safeyolo/safeyolo-guest ]; then
        _safeyolo_git_helper='!/run/safeyolo/safeyolo-guest git-credential'
    fi
    if ! git config --system --get-all credential.https://github.com.helper |
        grep -Fxq "$_safeyolo_git_helper"; then
        git config --system --add credential.https://github.com.helper "$_safeyolo_git_helper"
    fi
    unset _safeyolo_git_helper
fi

if [ -f /home/agent/.safeyolo-hooks/agent-init.sh ]; then
    if "$GUEST_HELPER" retained-state startup-allowed >/dev/null 2>&1; then
        su agent -c "bash /home/agent/.safeyolo-hooks/agent-init.sh" || true
    else
        INIT_AFTER_MAINTENANCE=1
    fi
fi

# --------------------------------------------------------------------------
# 4. Run the host-script-provided foreground command, or bash
#
# The host script (`safeyolo agent add --host-script ...`) may write an
# executable at /home/agent/.safeyolo-command. If present, we exec
# that. Otherwise the sandbox boots to an interactive bash login. In
# both cases SAFEYOLO_AGENT_ARGS (from `agent run -- …`) is appended
# as extra arguments to the command, for users who want to pass
# flags at run time rather than baking them into the command file.
# --------------------------------------------------------------------------

# vsock-term is on the config share (cross-compiled, no rootfs rebuild needed)
VSOCK_TERM="/safeyolo/vsock-term"
if [ ! -x "$VSOCK_TERM" ]; then
    # Fallback to rootfs copy if config share version not present
    VSOCK_TERM="/usr/local/bin/vsock-term"
fi

# Keep Bash as PID 1 after the kernel check. A physical VZ test reported a low
# limit after the final idle exec. A child can wait without replacing PID 1.
# The wait command also reaps the child when it exits.
PID1_IDLE_CHILD=""

graceful_shutdown() {
    trap - TERM INT
    stop_guest_schedulers
    stop_guest_clock
    if [ -n "${PID1_IDLE_CHILD:-}" ]; then
        kill "$PID1_IDLE_CHILD" 2>/dev/null || true
        wait "$PID1_IDLE_CHILD" 2>/dev/null || true
        PID1_IDLE_CHILD=""
    fi
    exit 0
}

# runsc sends TERM to PID 1 during a graceful stop. Bash does not exit from
# the idle wait on TERM by default when it is PID 1, so handle it explicitly.
trap graceful_shutdown TERM INT

COMMAND_SUPERVISOR_PID=
COMMAND_SUPERVISOR_BINDING=
COMMAND_SUPERVISOR_STATE=/home/agent/.safeyolo-command-supervisor.json
COMMAND_SUPERVISOR_STOP=/home/agent/.safeyolo-command-supervisor.stop
if [ ! -x "$GUEST_HELPER" ]; then
    echo 'FATAL: required guest helper is missing: /safeyolo/safeyolo-guest; restage the installed guest assets' >&2
    exit 127
fi

command_supervisor_terminal() {
    [ -f "$COMMAND_SUPERVISOR_STATE" ] &&
        grep -Eq '"state":"(failed|stopped)"' "$COMMAND_SUPERVISOR_STATE"
}

command_supervisor_live() {
    [ -n "$COMMAND_SUPERVISOR_PID" ] || return 1
    kill -0 "$COMMAND_SUPERVISOR_PID" 2>/dev/null || return 1
    ! ps -p "$COMMAND_SUPERVISOR_PID" -o stat= 2>/dev/null | grep -q '^Z'
}

stop_command_supervisor_if_requested() {
    [ -f "$COMMAND_SUPERVISOR_STOP" ] || return 0
    if command_supervisor_live; then
        # The durable stop fence is written by the host before it stops the
        # sandbox. Signal the live guest owner too so a direct recovery-shell
        # stop reaches the command without waiting for the command to exit.
        kill -TERM "$COMMAND_SUPERVISOR_PID" 2>/dev/null || true
    fi
}

start_command_supervisor_if_needed() {
    "$GUEST_HELPER" retained-state startup-allowed >/dev/null 2>&1 || return 0
    [ -f /safeyolo/command-supervisor-enabled ] || return 0
    stop_command_supervisor_if_requested
    [ -f "$COMMAND_SUPERVISOR_STOP" ] && return 0
    command_supervisor_terminal && return 0
    if command_supervisor_live; then
        return 0
    fi
    if [ -n "$COMMAND_SUPERVISOR_PID" ]; then
        supervisor_status=0
        wait "$COMMAND_SUPERVISOR_PID" 2>/dev/null || supervisor_status=$?
        # The surviving parent records the exit before replacement. The
        # helper excludes a saved terminal result or intentional stop fence.
        if ! su agent -s /bin/bash -c "'$GUEST_HELPER' supervise owner-exit '$COMMAND_SUPERVISOR_BINDING' '$supervisor_status'"; then
            echo '[per-run] command supervisor exit publication failed; saved owner state remains available' >&2
        fi
        COMMAND_SUPERVISOR_PID=
    fi
    # Bind the reaped owner to the state PID 1 actually starts. A host probe
    # or harness replacement may publish another launch before the next reap.
    COMMAND_SUPERVISOR_BINDING=$("$GUEST_HELPER" supervise owner-binding) || return 1
    # PID 1 is the durable owner: if this child is killed, the next loop
    # iteration starts a fresh runtime supervisor. The supervisor records its
    # command PID and start token so a replacement fences an orphan before
    # resuming the preserved checkpoint.
    case "$(uname -r)" in
        *-gvisor)
            # The rootless Linux sudo shim needs only SETUID and SETGID. `su`
            # clears those capabilities, so retain them for the supervised
            # agent while leaving the wider guest capability set bounded and
            # inactive. Hardware VMs use their ordinary setuid sudo binary.
            setsid setpriv --reuid=agent --regid=agent --clear-groups \
                --inh-caps=+setuid,+setgid --ambient-caps=+setuid,+setgid \
                /bin/bash -c \
                "exec '$GUEST_HELPER' supervise" >/dev/null 2>&1 < /dev/null &
            ;;
        *)
            setsid su agent -s /bin/bash -c \
                "exec '$GUEST_HELPER' supervise" >/dev/null 2>&1 < /dev/null &
            ;;
    esac
    COMMAND_SUPERVISOR_PID=$!
    echo "[per-run] started guest command supervisor (pid=$COMMAND_SUPERVISOR_PID)" > /dev/console 2>/dev/null || true
}

keep_pid1_alive() {
    while :; do
        check_guest_schedulers
        start_command_supervisor_if_needed
        sleep 0.25 &
        PID1_IDLE_CHILD=$!
        wait "$PID1_IDLE_CHILD" || true
        PID1_IDLE_CHILD=""
    done
}

# All per-run setup is complete. Establish the externally visible PID 1
# contract at the common boundary before the host publishes readiness and
# before detach, host-terminal, or vsock-term can launch. The host waits for
# per-run-started, so an immediate agent-shell probe cannot race this check.
ensure_pid1_nofile
echo "$(date +%s)" > /safeyolo-status/per-run-started
echo "ready" > /safeyolo-status/vm-status
echo "[per-run-started written] pid=$$" > /dev/console 2>/dev/null || true

# Publish transport readiness before this work gate so the host can collect,
# patch and recover the guest. User hooks, schedulers and coding commands wait;
# manual-mode boots keep their original early initialization above.
until "$GUEST_HELPER" retained-state startup-allowed >/dev/null 2>&1; do
    sleep 0.25 &
    PID1_IDLE_CHILD=$!
    wait "$PID1_IDLE_CHILD" || true
    PID1_IDLE_CHILD=""
done
if [ "${SCHEDULERS_AFTER_MAINTENANCE:-}" = "1" ]; then
    start_guest_schedulers
fi
if [ "${INIT_AFTER_MAINTENANCE:-}" = "1" ]; then
    su agent -c "bash /home/agent/.safeyolo-hooks/agent-init.sh" || true
fi

# Detach mode: skip vsock terminal, keep VM alive for SSH access.
# The host-side safeyolo-vm runs with --no-terminal so it doesn't
# try to connect vsock. sshd is already running in background.
if [ "${SAFEYOLO_DETACH:-}" = "1" ]; then
    echo "Detach mode: VM running, SSH ready" >&2
    keep_pid1_alive
fi

if [ "${SAFEYOLO_HOST_TERMINAL:-}" = "1" ]; then
    # Linux/gVisor: the host CLI launches the agent via `runsc exec`,
    # which bridges the user's terminal into the sandbox directly.
    # Keep the container alive so runsc exec has a target.
    keep_pid1_alive
elif [ -x "$VSOCK_TERM" ]; then
    # macOS: vsock-term sets up the PTY, drops privileges, sets PATH,
    # and execs the command. A shell wrapper (bash -lc) would break
    # the TTY connection, causing process.stdout.isTTY to be undefined
    # in Node.js.
    if [ -x /home/agent/.safeyolo-command ]; then
        "$VSOCK_TERM" --uid 1000 --gid 1000 --home /home/agent --cwd /workspace \
            /home/agent/.safeyolo-command ${SAFEYOLO_AGENT_ARGS:-} || true
    else
        "$VSOCK_TERM" --uid 1000 --gid 1000 --home /home/agent --cwd /workspace \
            bash -l || true
    fi
else
    echo "Error: no terminal bridge available" >&2
    echo "terminal-failed" > /safeyolo-status/vm-status
fi

# Agent exited -- shut down the VM cleanly.
# We are PID 1, so /sbin/{reboot,poweroff,halt} don't work: they signal init,
# which is us. Call the reboot() syscall directly via busybox, which relies
# on PSCI (CONFIG_ARM_PSCI_FW=y) to hand off to VZ.
stop_guest_schedulers
stop_guest_clock
sync
/usr/bin/busybox poweroff -f 2>/dev/null || true
# Unreachable if poweroff succeeded. The fallback keeps PID 1 alive. The host
# force-stops the VM after five seconds.
keep_pid1_alive
