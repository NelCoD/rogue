#!/bin/sh
set -eu
cd "$(dirname "$0")"
case "${1:-up}" in
 up|smoke|full|verify|failover)
   # Compose also reads .env. Use its resolved settings for the host-side
   # Python clients so they contact the dashboard belonging to this project.
   settings=$(docker compose config --format json app | python3 -c '
import json, sys
env = json.load(sys.stdin)["services"]["app"]["environment"]
print(env["LAB_NET_PREFIX"], env["LAB_DASHBOARD_PORT"])
')
   export LAB_NET_PREFIX="${settings% *}" LAB_DASHBOARD_PORT="${settings#* }"
   ;;
esac
case "${1:-up}" in
 up)
   umask 077
   mkdir -p state/health state/dpi state/client state/results
   python3 lab/certs.py
   docker compose up -d --build
   python3 lab/wait_ready.py
   echo "Панель: http://127.0.0.1:${LAB_DASHBOARD_PORT:-8765}"
   ;;
 down) docker compose down --remove-orphans ;;
 smoke|full)
   if [ -n "${3:-}" ]; then python3 lab/cli.py "$1" "${2:-20261114}" "$3"; else python3 lab/cli.py "$1" "${2:-20261114}"; fi
   ;;
 compare) shift; python3 lab/cli.py compare "$@" ;;
 tun-compare|tun-audit|tun-cycle)
   case "$1" in tun-compare) script=run ;; tun-audit) script=audit ;; tun-cycle) script=cycle ;; esac
   shift
   # Git for Windows may have python.exe and a Store stub for python3.exe.
   if [ -n "${MSYSTEM:-}" ]; then py=python; else py=python3; fi
   "${PYTHON:-$py}" "lab/tun_compare/$script.py" "$@"
   ;;
 detect) shift; python3 lab/traffic_detection/run.py "$@" ;;
 vps-test)
   shift
   python3 -m unittest discover -s server -p 'test_*.py'
   server_image=$(docker build --quiet server)
   python3 lab/vps_server/run.py --image "$server_image" "$@"
   ;;
 test)
   # These suites exercise the Linux runtime and its pinned HTTP/2 dependencies.
   container_tests="test_lab test_low_latency test_security test_configuration test_observation test_dpi_scenarios test_dpi_server test_udp_impair test_udp_benchmark test_experiment_transaction test_quic_observer test_workload_alignment"
   for file in lab/test_*.py; do
     module=${file##*/}
     case " $container_tests " in
       *" ${module%.py} "*) continue ;;
     esac
     python3 -m unittest discover -s lab -p "$module"
   done
   # Several suites import a local module named run or audit. Isolate discovery.
   for dir in lab/*/; do
     set -- "${dir}"test_*.py
     [ -f "$1" ] || continue
     python3 -m unittest discover -s "$dir" -p 'test_*.py'
   done
   docker compose exec -T -e TMPDIR=/results app python -m unittest $container_tests
   ;;
 verify) python3 lab/verify.py; python3 lab/verify_h2.py ;;
 failover) python3 lab/verify_failover.py "${2:-2}" ;;
 *) echo "Usage: $0 [up|down|smoke [seed] [per-group]|full [seed] [per-group]|compare [report1 report2]|tun-cycle {unit|quick|confirm|full|list|show|pin|cleanup|resolve}|tun-compare --output FILE [--seconds N]|tun-audit FILE|detect {evaluate|inspect|prefixes|endpoints|site}|test|vps-test [--subnet CIDR]|verify|failover [per-load]]"; exit 2 ;;
esac
