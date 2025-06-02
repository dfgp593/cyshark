from collections import defaultdict
from lib.config import CONFIG
from json import dumps

def tcp_syn_count_calc(traffic_metrics):
    captured_metrics = traffic_metrics["tcp_syn_count"]
    counter = 0
    for item in captured_metrics:
        if item:
            counter += 1
    return counter

def tcp_ack_ratio_calc(traffic_metrics):
    captured_metrics = traffic_metrics["tcp_ack_ratio"]
    syn_counter = 0
    ack_counter = 0
    for item in captured_metrics:
        if item == 0:
            syn_counter += 1
            ack_counter += 1
        elif item == 1:
            syn_counter += 1
        elif item == 2:
            ack_counter += 1
    if syn_counter == 0:    # Conflict with division by zero
        return 0.0
    return round((ack_counter / syn_counter), 2)

def tcp_interarrival_time_avg_calc(traffic_metrics):
    captured_metrics = traffic_metrics["tcp_interarrival_time_avg"]
    if len(captured_metrics) < 2:
        return 0.0  # Not enough packets to compute inter-arrival time
    
    inter_arrival_times = []
    for i in range(1, len(captured_metrics)):
        delta = captured_metrics[i] - captured_metrics[i - 1]
        inter_arrival_times.append(delta)

    avg = sum(inter_arrival_times) / len(inter_arrival_times)
    return round(avg, 2)

def src_ip_packet_rate_calc(traffic_metrics):
    captured_metrics = traffic_metrics["src_ip_packet_rate"]
    window_duration = CONFIG["sniff_window_seconds"]

    # Counting IP ocurrences during the window
    ip_counts = defaultdict(int)
    for ip in captured_metrics:
        ip_counts[ip] += 1
    
    if not ip_counts:  # Handle empty case
        return 0.0
    
    # Calculate IP rate and store into an array
    rates = [count/window_duration for ip, count in ip_counts.items()]
    avg_rate = sum(rates) / len(rates)
    return round(avg_rate, 2)

def src_ip_connection_count_calc(traffic_metrics):
    captured_metrics = traffic_metrics["src_ip_connection_count"]
    
    # Count connections by IP
    ip_connections = defaultdict(int)
    for ip in captured_metrics:
        ip_connections[ip] += 1
    
    if not ip_connections:  # Handle empty case
        return 0.0
    
    connection_counts = list(ip_connections.values())
    avg_rate = sum(connection_counts) / len(connection_counts)
    return round(avg_rate, 2)

def unique_dst_ports_calc(traffic_metrics):
    captured_metrics = traffic_metrics["unique_dst_ports"]

    # Count the number of different ports
    dport_by_src = defaultdict(set)
    for ip, dport in captured_metrics:
        dport_by_src[ip].add(dport)
    
    if not dport_by_src:  # Handle empty case
        return 0
    
    num_dst_port = {k: len(v) for k, v in dport_by_src.items()}
    return dumps(num_dst_port, separators=("-", ":"))

def unique_dst_ips_calc(traffic_metrics):
    captured_metrics = traffic_metrics["unique_dst_ips"]

    # Count the number of different destination IPs
    dst_ip_by_src = defaultdict(set)
    for src_ip, dst_ip in captured_metrics:
        dst_ip_by_src[src_ip].add(dst_ip)
    
    if not dst_ip_by_src:  # Handle empty case
        return 0
    
    num_dst_ip = {k: len(v) for k, v in dst_ip_by_src.items()}
    return dumps(num_dst_ip, separators=("-", ":"))

def socket_dest_data_volume_calc(traffic_metrics):
    captured_metrics = traffic_metrics["socket_dest_data_volume"]

    socket_volumes = defaultdict(int)
    for dst_ip, port, size in captured_metrics:
        socket_volumes[dst_ip + ":" + str(port)] += size

    if not socket_volumes:  # Handle empty case
        return 0

    return dumps(socket_volumes, separators=("-", ":"))

def tcp_reset_count_calc(traffic_metrics):
    captured_metrics = traffic_metrics["tcp_reset_count"]
    counter = 0
    for item in captured_metrics:
        if item:
            counter += 1
    return counter

def rej_rst_error_rate_calc(traffic_metrics):
    captured_metrics = traffic_metrics["rej_rst_error_rate"]
    rst_rej_count = 0
    syn_count = 0
    for item in captured_metrics:
        if item:
            rst_rej_count += 1
        else:
            syn_count += 1
    if syn_count == 0:  # Handle division by zero
        return 0.0
    return round(rst_rej_count/syn_count, 2)

CALCULATION_FUNCTIONS = {
    "tcp_syn_count": tcp_syn_count_calc,
    "tcp_ack_ratio": tcp_ack_ratio_calc,
    "tcp_interarrival_time_avg": tcp_interarrival_time_avg_calc,
    "src_ip_packet_rate": src_ip_packet_rate_calc,
    "src_ip_connection_count": src_ip_connection_count_calc,
    "unique_dst_ports": unique_dst_ports_calc,
    "unique_dst_ips": unique_dst_ips_calc,
    "socket_dest_data_volume": socket_dest_data_volume_calc,
    "tcp_reset_count": tcp_reset_count_calc,
    "rej_rst_error_rate": rej_rst_error_rate_calc
}