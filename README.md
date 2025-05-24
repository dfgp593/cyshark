# Cyshark

Cyshark is a tool that sniffs network traffic (similar to Wireshark) and identifies malicious patterns based on extracted features and rules.

## Configuration File

Edit the configuration file to modify the behavior of the tool.

1. `sniff_network_interface`: The OS-recognized network interface on the system where the tool is running and from which traffic will be captured.
2. `sniff_window_seconds`: The time window (in seconds) during which traffic is captured and predefined features are calculated.
3. `csv_results_filename`: The name of the `.csv` file where the results will be stored. This file serves as persistent storage for the extracted features and their assigned tags.
4. `extracted_features`: A list of feature names to be calculated for the captured traffic. Each feature is assigned either `enabled` or `disabled`, indicating whether it should be calculated during tool execution.

## Extracted Features

These features are predefined metrics that help the tool determine whether network traffic is malicious. They are defined by the administrator and have corresponding implementations in the code for extraction and calculation.

1. `tcp_syn_count`: The number of packets with the `TCP SYN` flag set.  
   **Applicable only to TCP-layer packets.**

2. `tcp_ack_ratio`: The ratio of packets with the `TCP ACK` flag set to those with the `TCP SYN` flag set.  
   **Applicable only to TCP-layer packets.**

3. `tcp_interarrival_time_avg`: The average time between the arrivals of different TCP packets within a captured window.  
   **Applicable only to TCP-layer packets.**

4. `src_ip_packet_rate`: The average packet rate [packets per second] from the same IP address. First, a list is generated with the number of packets sent by each IP. Then, using the `sniff_window_seconds` parameter, the packet rate is calculated for each IP. Finally, the average of these rates is computed and used as the final metric.
   **Applicable only to IP-layer packets.**

5. `src_ip_connection_count`: The average number of connection initiation packets (with the `TCP SYN` flag set) seen from the same IP address. First, a list is created with the count of `TCP SYN` packets for each IP. Then, the average of these counts is calculated and used as the final metric.
   **Applicable only to IP-layer packets.**

6. `unique_dst_ports_max`: The maximum number of unique destination ports contacted by a single source IP within the capture window. For each source IP, a set of all destination ports it attempted to connect to is recorded. Then, the largest of these counts (i.e., the source IP that contacted the most distinct destination ports) is selected as the final metric. 
   **Applicable only to IP-layer packets with transport layer (TCP or UDP) headers.**

7. `unique_dst_ips_max`: The maximum number of unique destination IP addresses contacted by a single source IP within the capture window. For each source IP, a set of all destination IPs it attempted to communicate with is recorded. The largest of these counts (i.e., the source IP that contacted the most distinct destination addresses) is selected as the final metric. 
   **Applicable only to IP-layer packets with transport layer (TCP or UDP) headers.**

8. `port_data_volume_max`: The maximum accumulated data volume (in bytes) observed on any single destination port during the capture window. This metric sums the payload sizes of all packets directed to each port and returns the highest value found.. 
   **Applicable only to IP-layer packets with transport layer (TCP or UDP) headers.**
