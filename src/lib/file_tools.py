from csv import writer
from datetime import datetime

def init_csv_file(filename, extracted_features):
    with open(filename, 'w', newline='') as csvfile:
        csv_writer = writer(csvfile)
        header = ['timestamp'] + \
                [f for f, status in extracted_features.items() if status == "enabled"] + \
                ['is_malicious']
        csv_writer.writerow(header)

def append_window_results_csv(filename, result):
    with open(filename, 'a', newline='') as csvfile:
        csv_writer = writer(csvfile)
        csv_writer.writerow([datetime.now().isoformat()] + result)
