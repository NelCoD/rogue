#!/bin/sh
set -eu
cd "$(dirname "$0")"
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
 test) python3 -m unittest discover -s lab/triad_compare -p 'test_*.py'; python3 -m unittest discover -s lab/nat_poc -p 'test_*.py'; python3 -m unittest discover -s lab/gateway_poc -p 'test_*.py'; python3 -m unittest discover -s lab/tun_poc -p 'test_*.py'; python3 -m unittest discover -s lab -p 'test_certs.py'; python3 -m unittest discover -s lab -p 'test_udp_net.py'; python3 -m unittest discover -s lab -p 'test_udp_isolation.py'; python3 -m unittest discover -s lab -p 'test_xray_compare.py'; python3 -m unittest discover -s lab -p 'test_quic_udp_observer.py'; python3 -m unittest discover -s lab -p 'test_awg_preflight.py'; python3 -m unittest discover -s lab -p 'test_awg_lab.py'; python3 -m unittest discover -s lab -p 'test_awg_workloads.py'; python3 -m unittest discover -s lab -p 'test_compare_results.py'; python3 -m unittest discover -s lab -p 'test_tun_probe.py'; docker compose exec -T -e TMPDIR=/results app python -m unittest test_lab test_low_latency test_security test_configuration test_observation test_dpi_scenarios test_dpi_server test_udp_impair test_udp_benchmark test_experiment_transaction test_quic_observer test_workload_alignment ;;
 verify) python3 lab/verify.py; python3 lab/verify_h2.py ;;
 failover) python3 lab/verify_failover.py "${2:-2}" ;;
 *) echo "Usage: $0 [up|down|smoke [seed] [per-group]|full [seed] [per-group]|compare [report1 report2]|test|verify|failover [per-load]]"; exit 2 ;;
esac
