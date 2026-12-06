set -eu
export SAFEYOLO_RUNSC_PLATFORM=systrap
sy() { /home/ubuntu/sy/bin/safeyolo --instance-dir /home/ubuntu/sy "$@"; }
sy agent stop fixture1907
sy stop
for exe in safeyolo safeyolo-proxy; do
    install -m 755 "/home/ubuntu/package/bin/$exe" "/home/ubuntu/sy/bin/$exe.new"
    mv "/home/ubuntu/sy/bin/$exe.new" "/home/ubuntu/sy/bin/$exe"
done
/home/ubuntu/sy/bin/safeyolo --version
sy start
sy agent start fixture1907 --sandbox-only
sy agent mount fixture1907 /home/ubuntu/fixture/child:/evidence/forge
sy agent shell fixture1907 -c 'id -u; cat /evidence/marker'
sha256sum /home/ubuntu/sy/policy.toml /home/ubuntu/sy/agents/fixture1907/config.json > /home/ubuntu/policy-before-fault.sha256
