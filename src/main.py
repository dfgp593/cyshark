from scapy.all import AsyncSniffer
from threading import Lock
from time import sleep
from json import dump
from sys import exit
from signal import signal, SIGTERM, SIGINT
from lib.extract import EXTRACT_FUNCTIONS, attack_marker_extract, \
    attack_intervals
from lib.calculate import CALCULATION_FUNCTIONS
from lib.file_tools import init_csv_file, append_window_results_csv
from lib.config import CONFIG

# Load constants from JSON config
sniff_network_interface = CONFIG["sniff_network_interface"]
sniff_window_seconds = CONFIG["sniff_window_seconds"]
extracted_features = CONFIG["extracted_features"]
csv_results_filename = CONFIG["csv_results_filename"]

# Global variables
traffic_metrics_lock = Lock()
traffic_metrics = {key: [] for key, value in extracted_features.items()
                   if value["enabled"]}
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
        attack_marker_extract(packet)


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

    # Appending current window results to .csv (tagging is also applied)
    output_tag = append_window_results_csv(csv_results_filename,
                                           results_current_w,
                                           sniff_window_seconds)
    print("Results of the window:", results_current_w, output_tag)


def handle_exit(sig, frame):
    print("\n[*] Caught signal, stopping packet capture...")
    if sniffer and sniffer.running:
        sniffer.stop()
    try:
        with open("results/attacks_registry.txt", "w") as f:
            dump(attack_intervals, f, indent=4)
    except Exception as e:
        print("Error while saving attacks registry .txt file: " + str(e))
    exit(0)


# Main function
if __name__ == "__main__":
    signal(SIGINT, handle_exit)
    signal(SIGTERM, handle_exit)
    try:
        init_csv_file(csv_results_filename, extracted_features)
    except Exception as e:
        print("Error while initializing .csv file: " + str(e))
    sniffer = capture_traffic(sniff_network_interface)
    while True:
        sleep(sniff_window_seconds)
        process_metrics_window()
