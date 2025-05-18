class TrafficTagger:
    def __init__(self, config):
        self.thresholds = config["MALICIOUS_THRESHOLDS"]
        self.activation_mode = self.thresholds.get("activation", "any")
        
    def is_malicious(self, metrics):
        triggered = []
        
        for metric, threshold in self.thresholds.items():
            if metric == "activation":
                continue

            value = metrics[metric]
            if value is None:
                continue
                
            triggered.append(value > threshold)
        
        if not triggered:
            return False
            
        if self.activation_mode == "any":
            return any(triggered)
        else:
            return all(triggered)
