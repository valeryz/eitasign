#!/bin/sh
# compare.sh -- run every example bundle on the host and on rv32 and diff the
# verdicts.
#
# Two traps this guards, both of which have already cost this tree a wrong
# conclusion:
#
#  * a stale bundle. `make` regenerates bundle.c from $(WIT), but a build that
#    fails leaves the previous ELF in place and the next run reports the
#    PREVIOUS bundle's answer. Every run here checks that the bundle the
#    harness names is the one asked for, and stops if it is not.
#  * a stale ELF. The link depends on the Makefile but not on the value of a
#    variable, so changing WATCHDOG_TICKS alone does not rebuild. Pass the
#    same value throughout a comparison.
set -e
cd "$(dirname "$0")"
HOSTSIM=../app/host/build/sim_check
TICKS=${WATCHDOG_TICKS:-1200000000}

[ -x "$HOSTSIM" ] || { echo "build the host oracle first: make -C ../app/host sim"; exit 2; }

# LOG is reported but NOT compared: cb.log_n is deliberately NULL on rv32
# because the emitted code mis-marshals its arguments (docs/trusted-surface.md),
# so the host counts events and rv32 counts none. Comparing it would fail every
# bundle that emits one and drown the differences that matter. It is printed so
# the gap stays visible instead of becoming invisible.
fail=0
for w in ../samples/*.wit; do
    n=$(basename "$w" .wit)

    host=$("$HOSTSIM" "$w" 2>&1 | grep -E '^  (outcome|gas used|SLOAD|SSTORE|calls|changes) ' \
           | tr -s ' ' | tr '\n' ';')

    # Regenerate and relink unconditionally. File mtimes here have one-second
    # granularity, and generating bundle.c then linking takes under a second,
    # so make saw an ELF that was not OLDER than its input and skipped the
    # link -- leaving the previous bundle's answer to be reported as this
    # one's. A comparison that silently measures the wrong bundle is worse
    # than no comparison, hence both the removal and the check below.
    rm -f bundle.c build/sim_rv32.elf
    make -s WATCHDOG_TICKS="$TICKS" WIT="$w" build/sim_rv32.elf >/dev/null 2>&1
    rm -f build/serial.txt
    qemu-system-riscv32 -machine virt -display none -bios none -kernel build/sim_rv32.elf \
        -no-reboot -serial file:build/serial.txt < /dev/null > /dev/null 2>&1 || true

    # The bundle the harness says it ran must be the one we asked for.
    got=$(sed -n 's/^bundle \([^,]*\),.*/\1/p' build/serial.txt | head -1)
    if [ "$got" != "$(basename "$w")" ]; then
        echo "$n: STALE -- the harness ran '$got'"; fail=1; continue
    fi
    if grep -q '^\*\*\* TRAP' build/serial.txt; then
        echo "$n: TRAP"; sed -n '/^\*\*\* TRAP/,$p' build/serial.txt | head -5; fail=1; continue
    fi

    rv32=$(grep -E '^  (outcome|gas used|SLOAD|SSTORE|calls|changes) ' build/serial.txt \
           | tr -s ' ' | tr '\n' ';')

    if [ "$host" = "$rv32" ]; then
        hl=$("$HOSTSIM" "$w" 2>&1 | sed -n 's/^  LOG *//p' | head -1)
        rl=$(sed -n 's/^  LOG *//p' build/serial.txt | head -1)
        note=""
        [ "$hl" != "$rl" ] && note="   [LOG host $hl, rv32 $rl -- known gap]"
        printf '%-28s agree   %s%s\n' "$n" "$(echo "$rv32" | tr ';' ' ')" "$note"
    else
        printf '%-28s DIFFER\n  host: %s\n  rv32: %s\n' "$n" "$host" "$rv32"; fail=1
    fi
done
exit $fail
