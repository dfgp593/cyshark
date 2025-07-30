from csv import writer
import datetime
from lib.tagging import is_malicious


def init_csv_file(filename, extracted_features):
    with open(filename, "w", newline="") as csvfile:
        csv_writer = writer(csvfile)
        header = (
            ["timestamp"]
            + [k for k, v in extracted_features.items() if v["enabled"]]
            + ["is_malicious"]
        )
        csv_writer.writerow(header)


def append_window_results_csv(filename, result, window_duration):
    timestamp = datetime.datetime.now(datetime.timezone.utc)
    tag = 1 if is_malicious(timestamp, window_duration) else 0
    with open(filename, "a", newline="") as csvfile:
        csv_writer = writer(csvfile)
        csv_writer.writerow([timestamp.isoformat()] + result + [tag])
    return tag
