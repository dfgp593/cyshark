from scapy.all import AsyncSniffer
from threading import Lock
from time import sleep
from extract import *
from calculate import *
from config import CONFIG

# Load constants from JSON config
SNIFF_NETWORK_INTERFACE = CONFIG["SNIFF_NETWORK_INTERFACE"]
SNIFF_WINDOW_SECONDS = CONFIG["SNIFF_WINDOW_SECONDS"]
EXTRACTED_FEATURES = CONFIG["EXTRACTED_FEATURES"]

# Global variables
traffic_metrics_lock = Lock()
traffic_metrics = {key: [] for key, status in EXTRACTED_FEATURES.items() if status == "enabled"}
features_extract_func = [locals()[name + "_extract"] for name, status in EXTRACTED_FEATURES.items() if status == "enabled"]
features_calc_func = [locals()[name + "_calc"] for name, status in EXTRACTED_FEATURES.items() if status == "enabled"]

# Prevalidation of variables
if len(traffic_metrics) == 0:
    raise Exception("You have to enable at least one feature to be captured")

# Traffic process function
def process_packet(packet):
    with traffic_metrics_lock:
        for extract_func in features_extract_func:
            extract_func(packet, traffic_metrics)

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
    
    # Final calculation of metrics of the current window
    results_current_w = []
    for calc_func in features_calc_func:
        results_current_w.append(calc_func(current_metrics))
    print("Results of the window:", results_current_w)

# Main function
if __name__ == "__main__":
    sniffer = capture_traffic(SNIFF_NETWORK_INTERFACE)
    try:
        while True:
            sleep(SNIFF_WINDOW_SECONDS)
            process_metrics_window()
    except KeyboardInterrupt:
        print("\n[*] Stopping the capture of packets...")
        sniffer.stop()
    finally:
        sniffer.stop()
