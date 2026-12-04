#!/system/bin/sh
# ColorOS RC9 does not reliably re-enable the Exynos touch controller after doze.
set -eu

touch=/sys/class/sec/tsp
guard="$touch/disable_on_doze"
logger=/system/bin/log

if [ "$(/system/bin/getprop ro.boot.hardware)" != exynos2100 ] ||
    [ "$(/system/bin/getprop ro.boot.em.model)" != SM-G998B ] ||
    [ "$(/system/bin/getprop ro.product.device)" != OP611FL1 ]; then
    exit 0
fi

for attempt in $(seq 1 20); do
    if [ -w "$guard" ]; then
        printf '0\n' > "$guard"
        test "$(cat "$guard")" = 0
        "$logger" -t p3s-touch-doze "Touchscreen doze guard set to 0"
        exit 0
    fi
    sleep 1
done

"$logger" -p e -t p3s-touch-doze "Touchscreen doze guard was unavailable"
exit 1
