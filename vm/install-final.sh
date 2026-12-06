set -eu -o pipefail
export LC_ALL=C
expected=0ee90ae0c53a77c0f9122b23984ba12a754ca43a
install -d -m 700 ../pr-bin
for exe in safeyolo safeyolo-proxy; do
    strip --strip-debug -o "../pr-bin/$exe" "/workspace/safeyolo/proxy/target/debug/$exe"
done
../pr-bin/safeyolo --version | tee build-version.txt
rg -q "$expected" build-version.txt
tar -C ../pr-bin -cf - safeyolo safeyolo-proxy | gzip -1 | ssh -F ssh.conf sy1907 'set -eu; mkdir -p ~/updated; tar -xz -C ~/updated; for exe in safeyolo safeyolo-proxy; do mv ~/updated/$exe ~/candidate-final/$exe; done; ~/candidate-final/safeyolo --version'
python3 verify-final-state.py > control-acceptance.log 2>&1
ssh -F ssh.conf sy1907 'set -eu; export SAFEYOLO_RUNSC_PLATFORM=systrap; ~/sy/bin/safeyolo --instance-dir ~/sy stop; for exe in safeyolo safeyolo-proxy; do install -m755 ~/candidate-final/$exe ~/sy/bin/$exe.new; mv ~/sy/bin/$exe.new ~/sy/bin/$exe; done; ~/sy/bin/safeyolo --instance-dir ~/sy start' > final-instance.log 2>&1
python3 verify-recovery.py > recovery.log 2>&1
cat recovery.log
