from scapy.all import TCP, UDP, IP, Raw
from scapy.layers.inet6 import IPv6

attack_intervals = []


def get_ip(packet, type):
    if packet.haslayer(IP):
        if type == "src":
            return packet[IP].src
        return packet[IP].dst
    elif packet.haslayer(IPv6):
        if type == "src":
            return packet[IPv6].src
        return packet[IPv6].dst
    return None


def attack_marker_extract(packet):
    global attack_intervals  # noqa: F824
    if packet.haslayer(TCP) and packet[TCP].dport == 9999:
        marker_value = packet[TCP].seq
        timestamp = packet.time
        if marker_value == 0x4D41524B:  # "MARK"
            attack_intervals.append({"start": timestamp, "end": None})
            return {"dport": packet[TCP].dport, "marker_value": marker_value}
        elif marker_value == 0x454E444D:  # "ENDM"
            if attack_intervals and attack_intervals[-1]["end"] is None:
                attack_intervals[-1]["end"] = timestamp
            return {"dport": packet[TCP].dport, "marker_value": marker_value}


def tcp_syn_count_extract(packet, traffic_metrics):
    if packet.haslayer(TCP) and packet[TCP].flags & 0x02:  # Check set SYN flag
        traffic_metrics["tcp_syn_count"].append(True)
        return True


def tcp_ack_ratio_extract(packet, traffic_metrics):
    if packet.haslayer(TCP):
        ack_flag = packet[TCP].flags & 0x10 != 0  # Check set ACK flag
        syn_flag = packet[TCP].flags & 0x02 != 0  # Check set SYN flag
        if syn_flag and ack_flag:
            traffic_metrics["tcp_ack_ratio"].append(0)
            return 0
        elif syn_flag and not ack_flag:
            traffic_metrics["tcp_ack_ratio"].append(1)
            return 1
        elif not syn_flag and ack_flag:
            traffic_metrics["tcp_ack_ratio"].append(2)
            return 2
        else:
            traffic_metrics["tcp_ack_ratio"].append(3)
            return 3


def tcp_interarrival_time_avg_extract(packet, traffic_metrics):
    if packet.haslayer(TCP):
        traffic_metrics["tcp_interarrival_time_avg"].append(packet.time)
        return packet.time


def src_ip_packet_rate_extract(packet, traffic_metrics):
    src_ip = get_ip(packet, "src")
    if src_ip:
        traffic_metrics["src_ip_packet_rate"].append(src_ip)


def src_ip_connection_count_extract(packet, traffic_metrics):
    # Check packets initiating a TCP connection
    if packet.haslayer(TCP) and packet[TCP].flags & 0x02:
        src_ip = get_ip(packet, "src")
        if src_ip:
            traffic_metrics["src_ip_connection_count"].append(src_ip)
            return src_ip


def unique_dst_ports_extract(packet, traffic_metrics):
    if packet.haslayer(TCP) or packet.haslayer(UDP):
        src_ip = get_ip(packet, "src")
        if src_ip:
            port_num = packet[TCP].dport if packet.haslayer(TCP) \
                else packet[UDP].dport  # fmt: skip
            traffic_metrics["unique_dst_ports"].append((src_ip, port_num))
            return (src_ip, port_num)


def unique_dst_ips_extract(packet, traffic_metrics):
    src_ip = get_ip(packet, "src")
    dst_ip = get_ip(packet, "dst")
    if src_ip and dst_ip:
        traffic_metrics["unique_dst_ips"].append((src_ip, dst_ip))
        return (src_ip, dst_ip)


def socket_dest_data_volume_extract(packet, traffic_metrics):
    dst_ip = get_ip(packet, "dst")
    if (
        dst_ip
        and (packet.haslayer(TCP) or packet.haslayer(UDP))
        and packet.haslayer(Raw)
    ):
        port = packet[TCP].dport if packet.haslayer(TCP) else packet[UDP].dport
        traffic_metrics["socket_dest_data_volume"].append(
            (dst_ip, port, len(packet[Raw]))
        )
        return (dst_ip, port, len(packet[Raw]))


def tcp_reset_count_extract(packet, traffic_metrics):
    if packet.haslayer(TCP) and packet[TCP].flags & 0x04:  # Check set RST flg
        traffic_metrics["tcp_reset_count"].append(True)
        return True


def rej_rst_error_rate_extract(packet, traffic_metrics):
    if packet.haslayer(TCP):
        # Check RST or REJ special flag are set (conn rst or reject)
        if packet[TCP].flags & 0x04 or packet[TCP].reserved == 0x1:
            traffic_metrics["rej_rst_error_rate"].append(True)
            return True
        # Check if SYN and not ACK flags are set (conn attempt)
        elif packet[TCP].flags & 0x02 and not packet[TCP].flags & 0x10:
            traffic_metrics["rej_rst_error_rate"].append(False)
            return False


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
    "rej_rst_error_rate": rej_rst_error_rate_extract,
}
