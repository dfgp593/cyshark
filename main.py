from scapy.all import AsyncSniffer
from threading import Lock
from time import sleep
from network import tcp_syn_count, tcp_ack_count, tcp_interarrival_time_avg
from functions import process_sniff_window

# Constants
SNIFF_NETWORK_INTERFACE = "wlp2s0"
SNIFF_WINDOW = 10  # In seconds

# These names should have the lowercase and hypen convention to be able to later convert them to functions
EXTRACTED_FEATURES = [  
    "tcp_syn_count",
    "tcp_ack_count",
    "tcp_interarrival_time_avg"
]

# Global variables
traffic_metrics_lock = Lock()
traffic_metrics = { key: [] for key in EXTRACTED_FEATURES }
extracted_features_func = [ locals()[name] for name in EXTRACTED_FEATURES ]

# Traffic process function
def process_packet(packet):
    with traffic_metrics_lock:
        for feature_func in extracted_features_func:
            feature_func(packet, traffic_metrics)

# Traffic sniffer function
def capture_traffic(interface):
    print(f"[*] Capturing traffic on interface '{interface}'")
    sniffer = AsyncSniffer(iface=interface, prn=process_packet, store=False)
    sniffer.start()
    return sniffer

# Process the current window and restart the metrics
def process_metrics_window():
    with traffic_metrics_lock:
        current_metrics = {k: v.copy() for k, v in traffic_metrics.items()}
        for metric in traffic_metrics.values():
            metric.clear()
    result = process_sniff_window(current_metrics)
    print("Results of the window:", result)

# Main function
if __name__ == "__main__":
    sniffer = capture_traffic(SNIFF_NETWORK_INTERFACE)
    
    try:
        while True:
            sleep(SNIFF_WINDOW)
            process_metrics_window()
    except KeyboardInterrupt:
        print("\n[*] Stopping the capture of packets...")
        sniffer.stop()
    finally:
        sniffer.stop()
