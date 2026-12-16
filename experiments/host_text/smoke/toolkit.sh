# Exercise the small image's comparison and file preparation applets.
mkdir /work/check
cp /input/labels.txt /work/check/original
cmp /input/labels.txt /work/check/original
diff /input/labels.txt /work/check/original
printf 'alpha\nbeta\n' > /work/check/a
printf 'alpha\ngamma\n' > /work/check/b
comm -12 /work/check/a /work/check/b > /work/check/one
printf '\tindent\n' | expand | unexpand >> /work/check/one
cat /work/check/one | tee /work/check/two | tail -n 1 > /work/check/last
test "$(wc -l < /work/check/last)" -eq 1
awk 'NR == 1 {print $1}' /work/check/two > /work/check/result
cat /work/check/last >> /work/check/result
mv /work/check/result /work/check/done
cat /work/check/done > /stage/labels.txt
rm /work/check/last
