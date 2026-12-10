#!/system/bin/sh
# The framework and driver inputs are fixed ROM paths. Only one worker owns the panel.
set -eu
[ "$(getenforce)" = Enforcing ]
state=/dev/.p3s_rc9_wake
panel=/sys/class/sec/tsp
umask 077
exec 0<>"$state/lock"
if ! flock -n 0; then sleep 15; exit 0; fi
restore() {
    if [ -f "$state/closed" ]; then
        printf '1\n' > "$panel/input/enabled" && rm -f "$state/closed"
    fi
    if [ -f "$state/initial_aot" ] && [ "$(cat "$panel/input/secure_touch_enable")" = 0 ] && grep -q 'fod:0' "$panel/status"; then
        original=$(cat "$state/initial_aot")
        case "$original" in 0|1) ;; *) return 1 ;; esac
        if [ "$(cmd settings get --user 0 secure double_tap_to_wake)" != 1 ] ||
           [ "$(cmd settings get --user 0 secure oplus_customize_gesture_double_touch_on)" != 1 ]; then original=0; fi
        if ! grep -q "aot:$original" "$panel/status"; then printf 'aot_enable,%s\n' "$original" > "$panel/cmd"; fi
        grep -q "aot:$original" "$panel/status" && rm -f "$state/initial_aot"
    fi
}
restore
rm -f "$state/stop"
child=
finish() {
    trap - EXIT HUP INT TERM
    if [ -n "$child" ]; then kill "$child" 2>/dev/null || true; wait "$child" 2>/dev/null || true; fi
    restore
    rm -f "$state/worker"
}
trap finish EXIT
trap 'exit 0' HUP INT TERM
CLASSPATH=/system/framework/p3s-native-wake.jar /system/bin/app_process64 /system/bin --nice-name=p3s_rc9_wake org.example.p3s.wake.P3sWake --apply /system/etc/p3s-native-wake >"$state/startup.log" 2>&1 &
child=$!
printf '%s\n' "$child" >"$state/worker"
wait "$child"
