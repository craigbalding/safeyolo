set -eu -o pipefail
export LC_ALL=C
expected=2e9dfe5160c370076b6fd4e54a167b66e91db2fc
install -d -m 700 ../pr-bin
for exe in safeyolo safeyolo-proxy; do
    strip --strip-debug -o "../pr-bin/$exe" "/workspace/safeyolo/proxy/target/debug/$exe"
done
../pr-bin/safeyolo --version | tee build-version.txt
rg -q "${expected:0:8}" build-version.txt
tar -C ../pr-bin -cf - safeyolo safeyolo-proxy | gzip -1 | ssh -F ssh.conf sy1907 'set -eu; mkdir -p ~/candidate-final; tar -xz -C ~/candidate-final; cp ~/candidate-final/safeyolo ~/candidate/safeyolo.tmp; mv ~/candidate/safeyolo.tmp ~/candidate/safeyolo; ~/candidate/safeyolo --version'
for attempt in {1..120}; do
    if rg -q 'after-exit-baseline-fuse-[0-9]+' baseline-fuse-check.log; then break; fi
    sleep 2
done
rg -q 'after-exit-baseline-fuse-[0-9]+' baseline-fuse-check.log
python3 verify-legacy.py > legacy-final.log 2>&1
cat legacy-final.log
ssh -F ssh.conf sy1907 'bash -s' < candidate-start.sh > candidate-start.log 2>&1
tail -6 candidate-start.log
python3 check-fixture.py candidate > candidate-check.log 2>&1
python3 verify-recovery.py > recovery.log 2>&1
cat recovery.log
