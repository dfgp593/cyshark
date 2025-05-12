from scapy.all import sniff
from network import tcp_syn_count, tcp_ack_count, tcp_interarrival_time_avg
from functions import process_sniff_window

# Constants
SNIFF_NETWORK_INTERFACE = "wlp2s0"
SNIFF_WINDDOW = 10  # In seconds

# These names should have the lowercase and hypen convention to be able to later convert them to functions
EXTRACTED_FEATURES = [  
    "tcp_syn_count",
    "tcp_ack_count",
    "tcp_interarrival_time_avg"
]

# Global variables
traffic_metrics = { key: [] for key in EXTRACTED_FEATURES }
extracted_features_func = [ locals()[name] for name in EXTRACTED_FEATURES ]

# Traffic process function
def process_packet(packet):
    for item in extracted_features_func:
        item(packet, traffic_metrics)

# Traffic sniffer function
def capture_traffic(interface):
    print(f"[*] Capturing traffic on interface '{interface}'")
    sniff(iface=interface, prn=process_packet, store=False, timeout=SNIFF_WINDDOW)
    res = process_sniff_window(traffic_metrics)

    print(res)

# Main function
if __name__ == "__main__":
    capture_traffic(interface=SNIFF_NETWORK_INTERFACE)
