class TrafficTagger:
    def __init__(self, config):
        self.extracted_features = config["extracted_features"]
        self.activation_mode = config["malicious_threshold_activation"]
        
    def is_malicious(self, metrics):
        triggered = []
        for key, value in self.extracted_features.items():
            if not value["enabled"]:
                continue
            metric = metrics[key]
            if metric is None:
                continue  
            triggered.append(metric > value["malicious_threshold"])
        if not triggered:
            return False
        if self.activation_mode == "any":
            return any(triggered)
        else:
            return all(triggered)
