#!/bin/bash

batch_size=1000  # Adjust the batch size as needed
total_packets=10000  # Set the total number of packets you want to capture
duration_per_batch=300  # Set the duration (in seconds) for each capture batch
# Capture on the interface that carries the default route. DONATIX_IFACE overrides
# it, for a sensor watching a span port that carries no default route of its own.
interface="${DONATIX_IFACE:-}"
if [ -z "$interface" ]; then
    interface=$(ip route show default | awk '{for (i = 1; i < NF; i++) if ($i == "dev") {print $(i + 1); exit}}')
fi
# No default route (or none yet, at boot): fall back to the first interface that is
# up and is not loopback, rather than handing tshark an empty -i and spinning.
if [ -z "$interface" ]; then
    interface=$(ip -o link show up | awk -F': ' '$2 != "lo" {print $2; exit}')
fi
if [ -z "$interface" ]; then
    echo "tsharkQuery: no capture interface found, giving up" >&2
    exit 1
fi
echo "tsharkQuery: capturing on $interface" >&2


# Loop until the total number of packets is reached
while [ $total_packets -gt 0 ]; do
    # Capture a batch of packets
    # tshark query to capture the dns records based on the batch size 
    # and then the python script will insert the data in sqlite3 db
    # unbuffer tshark -i w;p0s20f3 -c $batch_size -f "(udp src port 53) or (udp src port 5353) or (udp dst port 53) or (udp dst port 5353)" -n -T fields -e frame.interface_name -e _ws.col.Time -e ip.dst -e udp.dstport -e ip.src -e udp.srcport -e dns.flags.rcode -e dns.qry.name -e dns.qry.name.len -e dns.count.labels -e dns.qry.type -e dns.resp.name -e dns.resp.type -e dns.resp.ttl -e dns.resp.len -e dns.flags.response -e dns.resp.class -e dns.rr.udp_payload_size -e dns.a -e dns.aaaa -e dns.txt -e dns.ptr.domain_name -E header=y -E separator="," -E occurrence=f -E aggregator="|" -t ad | ./noname.py

    # Alternatively, you can capture for a specific duration
    # tshark query to capture the dns records based on the duration 
    # and then the python script will insert the data in sqlite3 db
    # -l hands each packet to noname.py as soon as it is captured, so lookups show up live.
    # (unbuffer did that before, but its package, expect, is never installed.)
    # ip.* is blank on IPv6 packets, so ipv6.dst and ipv6.src come last; noname.py takes them off again.
    tshark -l -i "$interface" -a duration:$duration_per_batch -f "(udp src port 53) or (udp src port 5353) or (udp dst port 53) or (udp dst port 5353)" -n -T fields -e frame.interface_name -e _ws.col.Time -e ip.dst -e udp.dstport -e ip.src -e udp.srcport -e dns.flags.rcode -e dns.qry.name -e dns.qry.name.len -e dns.count.labels -e dns.qry.type -e dns.resp.name -e dns.resp.type -e dns.resp.ttl -e dns.resp.len -e dns.rr.udp_payload_size -e dns.a -e dns.aaaa -e dns.txt -e dns.ptr.domain_name -e ipv6.dst -e ipv6.src -E header=y -E separator="," -E occurrence=f -E aggregator="|" -t ad | ./noname.py

    # Decrement the total number of packets
    total_packets=$((total_packets - batch_size))

    # Sleep for a short duration before capturing the next batch
    sleep 1
done

