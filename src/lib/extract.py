from scapy.all import TCP, UDP, IP, Raw

attack_intervals = []

def attack_marker_extract(packet):
    global attack_intervals
    if packet.haslayer(TCP) and packet[TCP].dport == 9999:
        marker_value = packet[TCP].seq
        timestamp = packet.time
        
        if marker_value == 0x4D41524B:  # "MARK"
            attack_intervals.append({"start": timestamp, "end": None})
        elif marker_value == 0x454E444D:  # "ENDM"
            if attack_intervals and attack_intervals[-1]["end"] is None:
                attack_intervals[-1]["end"] = timestamp

def tcp_syn_count_extract(packet, traffic_metrics):
    if packet.haslayer(TCP) and packet[TCP].flags & 0x02:  # Check if the SYN flag is set (value 0x02)
        traffic_metrics["tcp_syn_count"].append(True)

def tcp_ack_ratio_extract(packet, traffic_metrics):
    if packet.haslayer(TCP):
        ack_flag = packet[TCP].flags & 0x10 != 0  # Check if the ACK flag is set (value 0x10)
        syn_flag = packet[TCP].flags & 0x02 != 0  # Check if the SYN flag is set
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

def unique_dst_ports_extract(packet, traffic_metrics):
    if packet.haslayer(TCP) or packet.haslayer(UDP):
        if packet.haslayer(IP):
            port_num = packet[TCP].dport if packet.haslayer(TCP) else packet[UDP].dport
            traffic_metrics["unique_dst_ports"].append((packet[IP].src, port_num))

def unique_dst_ips_extract(packet, traffic_metrics):
    if packet.haslayer(IP):
        traffic_metrics["unique_dst_ips"].append((packet[IP].src, packet[IP].dst))

def socket_dest_data_volume_extract(packet, traffic_metrics):
    if (packet.haslayer(TCP) or packet.haslayer(UDP)) and packet.haslayer(Raw):
        port = packet[TCP].dport if packet.haslayer(TCP) else packet[UDP].dport
        traffic_metrics["socket_dest_data_volume"].append((packet[IP].dst, port, len(packet[Raw])))

def tcp_reset_count_extract(packet, traffic_metrics):
    if packet.haslayer(TCP) and packet[TCP].flags & 0x04:  # Check if the RST flag is set
        traffic_metrics["tcp_reset_count"].append(True)

def rej_rst_error_rate_extract(packet, traffic_metrics):
    if packet.haslayer(TCP):
        if packet[TCP].flags & 0x04 or packet[TCP].reserved == 0x1: # Check RST or REJ special flag are set (conn rst or reject)
            traffic_metrics["rej_rst_error_rate"].append(True)
        if packet[TCP].flags & 0x02 and not packet[TCP].flags & 0x10:   # Check if SYN and not ACK flags are set (conn attempt)
            traffic_metrics["rej_rst_error_rate"].append(False)

EXTRACT_FUNCTIONS = {
    "tcp_syn_count": tcp_syn_count_extract,
    "tcp_ack_ratio": tcp_ack_ratio_extract,
    "tcp_interarrival_time_avg": tcp_interarrival_time_avg_extract,
    "src_ip_packet_rate": src_ip_packet_rate_extract,
    "src_ip_connection_count": src_ip_connection_count_extract,
    "unique_dst_ports": unique_dst_ports_extract,
    "unique_dst_ips": unique_dst_ips_extract,
    "socket_dest_data_volume": socket_dest_data_volume_extract,
    "tcp_reset_count": tcp_reset_count_extract,
    "rej_rst_error_rate": rej_rst_error_rate_extract
}