from scapy.all import TCP, IP

def tcp_syn_count_extract(packet, traffic_metrics):
    if packet.haslayer(TCP) and packet[TCP].flags & 0x02:  # Check if the SYN flag is set (value 0x02)
        traffic_metrics["tcp_syn_count"].append(True)

def tcp_ack_ratio_extract(packet, traffic_metrics):
    if packet.haslayer(TCP):
        ack_flag = packet[TCP].flags & 0x10 != 0  # Check if the ACK flag is set (value 0x10)
        syn_flag = packet[TCP].flags & 0x02 != 0  # Check if the SYN flag is set (value 0x02)
        if syn_flag and ack_flag:
            traffic_metrics["tcp_ack_ratio"].append(0)
        elif syn_flag and not ack_flag:
            traffic_metrics["tcp_ack_ratio"].append(1)
        elif not syn_flag and ack_flag:
            traffic_metrics["tcp_ack_ratio"].append(2)
        else:
            traffic_metrics["tcp_ack_ratio"].append(3)

def tcp_interarrival_time_avg_extract(packet, traffic_metrics):
    if packet.haslayer(TCP):
        traffic_metrics["tcp_interarrival_time_avg"].append(packet.time)

def src_ip_packet_rate_extract(packet, traffic_metrics):
    if packet.haslayer(IP):
        traffic_metrics["src_ip_packet_rate"].append(packet[IP].src)

def src_ip_connection_count_extract(packet, traffic_metrics):
    if packet.haslayer(TCP) and packet[TCP].flags & 0x02:  # Check packets initiating a TCP connection
        if packet.haslayer(IP):
            traffic_metrics["src_ip_connection_count"].append(packet[IP].src)

EXTRACT_FUNCTIONS = {
    "tcp_syn_count": tcp_syn_count_extract,
    "tcp_ack_ratio": tcp_ack_ratio_extract,
    "tcp_interarrival_time_avg": tcp_interarrival_time_avg_extract,
    "src_ip_packet_rate": src_ip_packet_rate_extract,
    "src_ip_connection_count": src_ip_connection_count_extract
}