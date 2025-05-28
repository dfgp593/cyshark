from lib.extract import attack_intervals

def is_malicious(timestamp, window_duration):
    window_start = timestamp.timestamp()
    window_end = timestamp.timestamp() + window_duration
    
    for interval in attack_intervals:
        attack_start = interval["start"]
        attack_end = interval["end"] or float('inf')
        
        # Verify superposition of attack windows
        if (window_start <= attack_end) and (window_end >= attack_start):
            return True
    return False
