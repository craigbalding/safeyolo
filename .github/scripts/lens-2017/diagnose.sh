#!/usr/bin/env bash
# One read-only policy comparison. No executor, compiler or policy change.
set -euo pipefail
record_dir="$RUNNER_TEMP/2017-diagnosis"
mkdir -p "$record_dir"
date --utc --iso-8601=seconds > "$record_dir/start.txt"
cat > "$record_dir/context.sh" <<'CONTEXT'
#!/usr/bin/env bash
set -uo pipefail
date --utc --iso-8601=seconds
id
uname -a
cat /proc/self/attr/current
grep -E '^(Uid|Gid|Cap|NoNewPrivs|Seccomp)' /proc/self/status
cat /proc/self/cgroup
for name in kernel.apparmor_restrict_unprivileged_userns kernel.unprivileged_userns_clone user.max_user_namespaces; do
  sysctl "$name" 2>&1 || true
done
bwrap_path=$(readlink -f "$(command -v bwrap)")
stat -c '%n %a %U:%G' "$bwrap_path"
sha256sum "$bwrap_path"
"$bwrap_path" --version
getcap "$bwrap_path" 2>&1 || true
# The same harmless prerequisite command that failed in the retained run.
printf '%s\n' 'COMMAND: bwrap --unshare-user --unshare-pid --die-with-parent --ro-bind / / /usr/bin/true'
"$bwrap_path" --unshare-user --unshare-pid --die-with-parent --ro-bind / / /usr/bin/true
printf 'bwrap_exit=%s\n' "$?"
CONTEXT
bash "$record_dir/context.sh" > "$record_dir/ordinary.log" 2>&1
sudo -n systemd-run --unit="lens-2017-diagnosis-$GITHUB_RUN_ID" --collect --wait --pipe \
  --uid="$(id -un)" --gid="$(id -gn)" --property=Delegate=yes \
  --setenv="PATH=$PATH" --working-directory="$GITHUB_WORKSPACE" \
  /bin/bash "$record_dir/context.sh" > "$record_dir/delegated.log" 2>&1
date --utc --iso-8601=seconds > "$record_dir/end.txt"
# Only Bubblewrap's applicable profile and audit decisions in this short window.
for path in /etc/apparmor.d/bwrap /etc/apparmor.d/bubblewrap /etc/apparmor.d/usr.bin.bwrap; do
  if test -f "$path"; then
    printf '\nPROFILE %s\n' "$path"
    sudo -n cat "$path"
  fi
done > "$record_dir/profiles.log" 2>&1
sudo -n cat /sys/kernel/security/apparmor/profiles 2>&1 | \
  grep -Ei 'bwrap|bubblewrap|unconfined|denied|permission' > "$record_dir/loaded-profiles.log" || true
set +e
sudo -n journalctl -k --since="$(cat "$record_dir/start.txt")" \
  --until="$(cat "$record_dir/end.txt")" --no-pager -o short-iso \
  > "$record_dir/kernel-window.private"
journal_status=$?
grep -Ei 'apparmor|userns|uid.map|bwrap|bubblewrap' "$record_dir/kernel-window.private" > "$record_dir/kernel-scoped.log"
filter_status=$?
rm "$record_dir/kernel-window.private"
printf 'journal_exit=%s\nfilter_exit=%s\n' "$journal_status" "$filter_status" > "$record_dir/audit-status.txt"
