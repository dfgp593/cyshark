from scapy.all import AsyncSniffer
from threading import Lock
from time import sleep
from lib.extract import EXTRACT_FUNCTIONS
from lib.calculate import CALCULATION_FUNCTIONS
from lib.file_tools import init_csv_file, append_window_results_csv
from lib.config import CONFIG
from lib.tagging import TrafficTagger

# Load constants from JSON config
sniff_network_interface = CONFIG["sniff_network_interface"]
sniff_window_seconds = CONFIG["sniff_window_seconds"]
extracted_features = CONFIG["extracted_features"]
csv_results_filename = CONFIG["csv_results_filename"]

# Global variables
tagger = TrafficTagger(CONFIG)
traffic_metrics_lock = Lock()
traffic_metrics = {key: [] for key, value in extracted_features.items() if value["enabled"] }
features_extract_func = [
    EXTRACT_FUNCTIONS[key] 
    for key, value in extracted_features.items() 
    if value["enabled"]
]
features_calc_func = [
    CALCULATION_FUNCTIONS[key] 
    for key, value in extracted_features.items() 
    if value["enabled"]
]

# Prevalidation of variables and initialization of other functions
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

    # Convert results to dict
    results_current_w_dict = dict(zip(
        [key for key, value in extracted_features.items() if value["enabled"]],
        results_current_w
    ))

    # Apply tagging
    is_malicious = tagger.is_malicious(results_current_w_dict)
    results_current_w.append(int(is_malicious))  # Tag is saved as 0 or 1

    # Appending current window results to .csv
    append_window_results_csv(csv_results_filename, results_current_w)
    print("Results of the window:", results_current_w)

# Main function
if __name__ == "__main__":
    try:
        init_csv_file(csv_results_filename, extracted_features)
    except Exception as e:
        print("Error while initializing .csv file: " + e)

    sniffer = capture_traffic(sniff_network_interface)
    try:
        while True:
            sleep(sniff_window_seconds)
            process_metrics_window()
    except KeyboardInterrupt:
        print("\n[*] Stopping the capture of packets...")
        sniffer.stop()
    finally:
        if sniffer.running:
            sniffer.stop()
