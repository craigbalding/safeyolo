#!/bin/bash
set -eu
for directory in "$@"; do
    mkdir "$directory/research-shell-metadata"
    for repeat in 1 2 3; do
        printf 'metadata path=%s repeat=%s files=200 workload=create-write-stat-unlink\n' "$directory" "$repeat"
        TIMEFORMAT='seconds=%R'
        time (
            for index in {1..200}; do
                printf '%0128d' 0 > "$directory/research-shell-metadata/$index"
            done
            stat "$directory"/research-shell-metadata/* >/dev/null
            rm "$directory"/research-shell-metadata/*
        )
    done
    rmdir "$directory/research-shell-metadata"
done
