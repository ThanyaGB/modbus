#!/bin/sh
# Firewall-container control:  fw.sh open|acl|dpi-packet|dpi-stream | capture-start <cfg> | capture-stop
IT=$(ip -o -4 addr show | awk '$4 ~ /^172\.20\.1\./ {print $2; exit}')
OT=$(ip -o -4 addr show | awk '$4 ~ /^172\.20\.2\./ {print $2; exit}')
PLC=172.20.2.10
case "$1" in
 capture-start)
   mkdir -p /results/pcaps
   setsid nohup tcpdump -i "$IT" -U -s 0 -w /results/pcaps/$2_it.pcap "tcp port 502" >/dev/null 2>&1 &
   setsid nohup tcpdump -i "$OT" -U -s 0 -w /results/pcaps/$2_ot.pcap "tcp port 502" >/dev/null 2>&1 &
   sleep 1; exit 0;;
 capture-stop) sleep 1; pkill tcpdump; sleep 1; exit 0;;
esac
iptables -F; iptables -t nat -F; iptables -X 2>/dev/null
iptables -P INPUT ACCEPT; iptables -P OUTPUT ACCEPT; iptables -P FORWARD DROP
iptables -A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null || iptables -A FORWARD -m state --state ESTABLISHED,RELATED -j ACCEPT
case "$1" in
 open)  iptables -P FORWARD ACCEPT ;;
 acl)   iptables -A FORWARD -s 172.20.1.0/24 -d $PLC -p tcp --dport 502 -j ACCEPT ;;
 dpi-packet|dpi-stream)
        iptables -t nat -A PREROUTING -i "$IT" -p tcp -d $PLC --dport 502 -j REDIRECT --to-ports 5020 ;;
 *) echo "unknown mode $1"; exit 2;;
esac
echo "firewall mode=$1 (IT=$IT OT=$OT)"; iptables -S | head -20; iptables -t nat -S | head -10
