from scapy.all import sniff
from network import tcp_syn_count, tcp_ack_count

# Constants
SNIFF_NETWORK_INTERFACE = "wlp2s0"
SNIFF_WINDDOW = 10  # In seconds

# These names should have the lowercase and hypen convention to be able to later convert them to functions
EXTRACTED_FEATURES = [  
    "tcp_syn_count",
    "tcp_ack_count"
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
    print(traffic_metrics["tcp_syn_count"])
    print(traffic_metrics["tcp_ack_count"])

# Main function
if __name__ == "__main__":
    capture_traffic(interface=SNIFF_NETWORK_INTERFACE)
