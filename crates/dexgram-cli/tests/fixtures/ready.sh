#!/bin/sh
test "$1" = "--config" && test "$2" = "/proc/self/fd/0" || exit 3
while IFS= read -r line; do
    case "$line" in
        *user-example*) user=yes ;;
        *127.0.0.1:19876*) socks=yes ;;
    esac
done < "$2"
test "$user:$socks" = yes:yes || exit 4
echo 'Successfully connected to endpoint' >&2
exec sleep 30
