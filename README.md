# Cyshark

Cyshark is a tool that captures (sniffs) network traffic (similar to Wireshark) and identifies malicious patterns based on extracted features and predefined rules.

## Getting Started

There are two methods to run the application:

### Using a Python Environment

This is the native method for running the application and is also recommended for development purposes.

**Prerequisites**

- Python v3.12 or newer
- Pip v24.0 or newer

**Steps**

1. Create a virtual environment:

```bash
python -m venv .venv
```

2. Activate the virtual environment:

```bash
source .venv/bin/activate
```

3. Install Python dependencies:

```bash
pip install -r requirements.txt
```

4. Run the application from the root folder of the project:

```bash
sudo $(which python) src/main.py
```

5. To deactivate the virtual environment:

```bash
deactivate
```

### Using Docker

The application is already dockerized and ready for immediate building and deployment using Docker.

> [!NOTE] 
> You may need sudo permissions to run thess commands.

**Prerequisites**

- Docker v28.1 or newer

**Steps**

1. Build the Docker image:

```bash
docker compose build
```

2. Run the application:

```bash
docker compose up
```

In both scenarios, the application relies on two directories that **must be present**:

- `results/`
- `config/`

In particular, a valid config file must exist inside the `config/` directory for the application to run properly. The next section explains the config file in detail.

## Configuration File

The configuration file is an editable `.json` file that defines all the input parameters required for the application to function correctly. Below is a description of each supported configuration field:

1. `sniff_network_interface`: The OS-recognized network interface on the system where the tool is running and from which traffic will be captured.
2. `sniff_window_seconds`: The time window (in seconds) during which traffic is captured and predefined features are calculated.
3. `csv_results_filename`: The name of the `.csv` file where the results will be stored. This file serves as persistent storage for the extracted features and their assigned tags.
4. `malicious_threshold_activation`: The strategy used to determine if the analyzed traffic is malicious. It can be:
   - `any`: If any feature exceeds its threshold, the traffic is labeled as malicious.
   - `all`: All features must exceed their thresholds for the traffic to be considered malicious.
5. `extracted_features`: A dictionary where each key is the name of a feature. Each feature contains:
   - `identifier`: Unique identifier number within the extracted features list
   - `enabled`: Boolean to enable/disable the feature.
   - `malicious_threshold`: A numeric threshold above which the feature is considered to indicate malicious behavior.

## Extracted Features

These features are predefined metrics that help the tool determine whether network traffic is malicious. They are defined by the administrator and have corresponding implementations in the code for extraction and calculation.

1. `tcp_syn_count`: The number of packets with the `TCP SYN` flag set.  
   **Applicable only to TCP-layer packets.**

2. `tcp_ack_ratio`: The ratio of packets with the `TCP ACK` flag set to those with the `TCP SYN` flag set.  
   **Applicable only to TCP-layer packets.**

3. `tcp_interarrival_time_avg`: The average time between the arrivals of different TCP packets within a captured window.  
   **Applicable only to TCP-layer packets.**

4. `src_ip_packet_rate`: The average packet rate [packets per second] from the same IP address. First, a list is generated with the number of packets sent by each IP. Then, using the `sniff_window_seconds` parameter, the packet rate is calculated for each IP. Finally, the average of these rates is computed and used as the final metric.
   **Applicable only to IP-layer packets.**

5. `src_ip_connection_count`: The average number of connection initiation packets (with the `TCP SYN` flag set) seen from the same IP address. First, a list is created with the count of `TCP SYN` packets for each IP. Then, the average of these counts is calculated and used as the final metric.
   **Applicable only to IP-layer packets.**

6. `unique_dst_ports_max`: The maximum number of unique destination ports contacted by a single source IP within the capture window. For each source IP, a set of all destination ports it attempted to connect to is recorded. Then, the largest of these counts (i.e., the source IP that contacted the most distinct destination ports) is selected as the final metric. 
   **Applicable only to IP-layer packets with transport layer (TCP or UDP) headers.**

7. `unique_dst_ips_max`: The maximum number of unique destination IP addresses contacted by a single source IP within the capture window. For each source IP, a set of all destination IPs it attempted to communicate with is recorded. The largest of these counts (i.e., the source IP that contacted the most distinct destination addresses) is selected as the final metric. 
   **Applicable only to IP-layer packets with transport layer (TCP or UDP) headers.**

8. `socket_dest_data_volume`: Dictionary with destination socket (key) and accumulated data volume (values) in bytes observed on any single destination destionation IP/port during the capture window.
   **Applicable only to IP-layer packets with transport layer (TCP or UDP) headers.**

9. `tcp_reset_count`: The number of packets with the `TCP RST` flag set.  
   **Applicable only to TCP-layer packets.**

## Attack Simulator Script

The project includes an attack simulation script designed to generate controlled malicious traffic patterns that Cyshark can detect. This script serves two key purposes:

1. Generates pseudo-malicious traffic for specific attack types
2. Automatically influences on Cyshark's behavior for it to tag malicious traffic periods in the output dataset

This script was created to be scalable, multiple attack types can be ran but the corresponding logic has to be added. The logic is added using python code but underneath it calls `shell` commands. Make sure to install the necessary pacakges in your OS or in the `attack_simulator.Dockerfile` to be able to use those commands.

### How It Works

The script uses specially crafted TCP marker packets (sent before and after attacks) that Cyshark recognizes:

- Start Marker: Sent when attack begins (`flags="E"`, `seq=0x4D41524B` ["MARK"])
- End Marker: Sent when attack completes (`flags="E"`, `seq=0x454E444D` ["ENDM"])

Cyshark automatically tags all captured traffic between these markers with `is_malicious=1` in the output dataset.

### Usage Methods

#### Method 1: Python Environment

Using the same environment configured in the *Getting Started* section:

```bash
sudo $(which python) src/attack_simulator.py <victim_ip> [options]
```

- Required Arguments:
   - **victim_ip** - it is the target IP address

- Optional Arguments:
   - **type** - it is the attack type which can be. Default is "syn_flood"
   - **duration**	- attack duration in seconds. Default is "60"

#### Method 2: Docker Execution

1. Build the attack simulator image:

```bash
docker build -f attack_simulator.Dockerfile -t cyshark-attacker .
```

2. Run the simulation:

```bash
docker run --rm \
  --cap-add=NET_ADMIN \
  --network host \
  cyshark-attacker \
  <victim_ip> [options]
```

> [!NOTE] 
> These commands require elevated privileges (sudo or --cap-add=NET_ADMIN) to craft raw network packets.
