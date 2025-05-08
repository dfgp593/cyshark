from scapy.all import TCP, IP

def tcp_syn_count(packet, traffic_metrics):
    if packet.haslayer(TCP):
        if packet[TCP].flags & 0x02 != 0:  # Check if the SYN flag is set (value 0x02)
            traffic_metrics["tcp_syn_count"].append(True)

def tcp_ack_count(packet, traffic_metrics):
    if packet.haslayer(TCP):
        if packet[TCP].flags & 0x10 != 0:  # Check if the ACK flag is set (value 0x10)
            traffic_metrics["tcp_ack_count"].append(True)