def process_sniff_window(traffic_metrics):
    res = []

    tcp_syn_count = tcp_syn_count_final(traffic_metrics["tcp_syn_count"])
    res.append(tcp_syn_count)
    res.append(syn_ack_ratio_final(tcp_syn_count, traffic_metrics["tcp_ack_count"]))
    res.append(tcp_interarrival_time_avg_final(traffic_metrics["tcp_interarrival_time_avg"]))

    return res

def tcp_syn_count_final(captured_metrics):
    counter = 0
    for item in captured_metrics:
        if item:
            counter += 1
    return float(counter)

def syn_ack_ratio_final(tcp_syn_count, captured_metrics):
    counter = 0
    for item in captured_metrics:
        if item:
            counter += 1
    if tcp_syn_count == 0:
        return 0
    return counter/tcp_syn_count

def tcp_interarrival_time_avg_final(captured_metrics):
    if len(captured_metrics) < 2:
        return 0.0  # Not enough packets to compute inter-arrival time
    
    inter_arrival_times = []
    for i in range(1, len(captured_metrics)):
        delta = captured_metrics[i] - captured_metrics[i - 1]
        inter_arrival_times.append(delta)

    avg = sum(inter_arrival_times) / len(inter_arrival_times)
    return avg
