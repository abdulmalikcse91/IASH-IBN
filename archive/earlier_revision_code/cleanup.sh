#!/bin/bash
# Remove everything a previous testbed run may have left behind (only names created by testbed.py).
pkill -9 -f ryu-manager; pkill -9 -f host_tools.py; pkill -9 -x hping3; pkill -9 -x iperf3
for p in $(ps ax -o pid,args | awk '/mininet:/ && !/awk/ {print $1}'); do kill -9 $p; done
for b in $(ovs-vsctl --timeout=5 list-br | grep -E '^s[0-9]+$'); do echo "-- --if-exists del-br $b"; done | xargs -r ovs-vsctl --timeout=60
for i in $(ip -o link show | grep -oE 's[0-9]+-eth[0-9]+' | sort -u); do ip link del $i 2>/dev/null; done
exit 0
