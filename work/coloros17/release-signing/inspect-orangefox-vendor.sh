#!/sbin/sh
# Gather mount references without changing recovery state or reading user files.
set -eu

test "$(getprop ro.orangefox.boot)" = 1
test "$(getprop ro.boot.em.model)" = SM-G998B
test "$(getprop ro.boot.bootloader)" = G998BXXSJHZC2

echo 'Vendor, ODM and parent mounts'
awk '$5 == "/" || $5 ~ /^\/(vendor|odm)(\/|$)/ {print}' /proc/self/mountinfo
for process in /proc/[0-9]*; do
    [ -e "$process/exe" ] || continue
    namespace=$(readlink "$process/ns/mnt" 2>/dev/null) || continue
    name=$(cat "$process/comm" 2>/dev/null) || continue
    vendor_ids=$(awk '$5 == "/vendor" {print $1}' "$process/mountinfo" 2>/dev/null) || continue
    [ -n "$vendor_ids" ] || continue
    printf '\nPID %s (%s) %s\n' "${process##*/}" "$name" "$namespace"
    awk '$5 == "/" || $5 ~ /^\/vendor(\/|$)/ {print}' "$process/mountinfo" 2>/dev/null || :
    for vendor_id in $vendor_ids; do
        grep -l -E "^mnt_id:[[:space:]]*$vendor_id$" "$process"/fdinfo/[0-9]* 2>/dev/null || :
    done
    for item in "$process/cwd" "$process/root" "$process/exe"; do
        target=$(readlink "$item" 2>/dev/null) || continue
        case "$target" in /vendor|/vendor/*) printf '%s %s\n' "$item" "$target";; esac
    done
    grep -E ' /vendor(/|$)' "$process/maps" 2>/dev/null | awk '{print $NF}' | sort -u || :
done

echo 'Relevant recovery service states'
getprop | grep -E 'init\.svc\..*(p3s|health|keystore|mtp|vold)' || :
