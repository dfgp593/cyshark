# Cyshark

Cyshark is a tool that captures (sniffs) network traffic (similar to Wireshark) and identifies malicious patterns based on extracted features and predefined rules.

## Getting Started

There are two methods to run Cyshark:

### Using a Python Environment

This is the native method for running the tool and is also recommended for development purposes.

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

4. Run the tool from the root folder of the project:

```bash
sudo $(which python) src/main.py
```

5. To deactivate the virtual environment:

```bash
deactivate
```

### Using Docker

The tool is already dockerized and ready for immediate building and deployment using Docker.

> [!NOTE] 
> You may need sudo permissions to run thess commands.

**Prerequisites**

- Docker v28.1 or newer

**Steps**

1. Build the Docker image:

```bash
docker compose build
```

This will build two images:
- `cyshark`: the actual tool.
- `attack_sim`: script to simulate attacks against the tool. Better explained later.

2. Run the tool:

```bash
docker compose up cyshark
```

In both scenarios, the tool relies on two directories that **must be present**:

- `results/`
- `config/`

In particular, a valid config file must exist inside the `config/` directory for the tool to run properly. The next section explains the config file in detail. The `results/` directory will have the final dataset file as a `.csv` and a `.txt` file containing the start and end timestamps of the attacks ran against the main tool during its execution.

## Development

### Local checks

From the repository root, activate the Python environment described above and
install the development dependencies with `python -m pip install -r requirements.txt`.

```bash
flake8 src/ tests/ conftest.py --count
black src/ tests/ conftest.py --check --diff
python -m pytest tests/ -q
```

To run the tests with the same coverage threshold as CI, use:

```bash
python -m pytest tests/ -q --cov=src --cov=src/lib --cov-report=term-missing --cov-fail-under=50
```

To reproduce the CI security report, run `bandit -r src/ --exit-zero`.
With Hadolint installed, run `hadolint Dockerfile attack_simulator.Dockerfile`
to check both Dockerfiles.

### Continuous integration

The [CI workflow](.github/workflows/ci_pipeline.yml) runs on pull requests
targeting `main` and pushes to `main` or `vuln_n_cache`. It runs Flake8, Black,
Hadolint, and Bandit, then runs the unit tests with a 50% minimum coverage
threshold across `src/`. Bandit findings appear in the job log and are
informational.

After the tests pass, CI builds both Docker images and scans them with Trivy.
A high or critical vulnerability with an available fix fails the corresponding
image job. CI caches Python dependencies and keeps a separate Docker build
cache for each image.

## Configuration File

The configuration file is an editable `config.json` file that defines all the input parameters required for the tool to function correctly. Below is a description of each supported configuration field:

1. `sniff_network_interface`: The OS-recognized network interface name on the system where the tool is running and from which traffic will be captured.
2. `sniff_window_seconds`: The time window (in seconds) during which traffic is captured and predefined features are calculated. Each record of the results file corresponds to the set of network features extracted during this time window.
3. `csv_results_filename`: The name of the `.csv` file where the results will be stored. This file serves as persistent storage for the extracted features and their assigned tags.
4. `extracted_features`: A dictionary where each key is the name of a network feature. Each feature contains:
   - `identifier`: Unique identifier number within the extracted features dictionary.
   - `enabled`: Boolean to enable/disable the extraction of the feature.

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

6. `unique_dst_ports`: Dictionary with source IP (key) and number of different destination ports to which the communication is done within the capture window.
   **Applicable only to IP-layer packets with transport layer (TCP or UDP) headers.**

7. `unique_dst_ips`: Dictionary with source IP (key) and number of different destination IP to which the communication is done within the capture window.
   **Applicable only to IP-layer packets with transport layer (TCP or UDP) headers.**

8. `socket_dest_data_volume`: Dictionary with destination socket (key) and accumulated data volume (values) in bytes observed on any single destination destionation IP/port during the capture window.
   **Applicable only to IP-layer packets with transport layer (TCP or UDP) headers.**

9. `tcp_reset_count`: The number of packets with the `TCP RST` flag set.  
   **Applicable only to TCP-layer packets.**

10. `rej_rst_error_rate`: The rate of connections that are rejected. This is computed as the ratio between the number of TCP segments with the `RST` flag set and the number of TCP segments with the `SYN` flag set.
   **Applicable only to TCP-layer packets.**


> [!NOTE] 
> If new features are to be included, make sure to add the corresponding functionality in the `extract.py` and `calculate.py` files and update this README accordingly.

## Attack Simulator Script

The project includes an attack simulation script designed to generate controlled malicious traffic patterns that Cyshark can detect. This script serves two key purposes:

1. Generates pseudo-malicious traffic for specific attack types
2. Automatically influences on Cyshark's behavior for it to tag malicious traffic periods in the output dataset

This script was created to be scalable, multiple attack types can be ran but the corresponding logic has to be added. The logic is added using python code but underneath it calls `shell` commands. Make sure to install the necessary pacakges in your OS or in the `attack_simulator.Dockerfile` to be able to use those commands.

### How It Works?

The script uses specially crafted `TCP` marker packets (sent before and after attacks) that Cyshark recognizes:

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
   - **victim_ip** - it is the target IP address. **Be careful to use an IP under your domain and control**.

- Optional Arguments:
   - **type** - it is the attack type which can be. Default is `syn_flood`. Check for the full list of available types in the `attack_functions` variable of the `attack_simulator.py` file.
   - **duration**	- attack duration in seconds. Default is `60`.

#### Method 2: Docker Execution

1. Build the attack simulator image, if not done during the docker setup of the [Getting started section](#cyshark):

```bash
docker build -f attack_simulator.Dockerfile -t attack_sim .
```

2. Run the simulator:

```bash
docker run --rm \
  --cap-add=NET_ADMIN \
  --network host \
  attack_sim \
  <victim_ip> [options]
```

> [!NOTE] 
> These commands require elevated privileges (sudo or --cap-add=NET_ADMIN) to craft raw network packets.

> [!WARNING] 
> When testing Cyshark, make sure the main tool and the attack script use different network interfaces (physical or virtualized). Running the two parts from the same host could lead to inconsistencies in detecting the attack start/end markers.

## Linters and formatting

This project is configured with two linters/formatters that help standardize the format of Python files. It is recommended to use these tools in **check mode** only, and then manually apply the suggested changes so you can catch possible false positives.

1. `flake8` - A widely used linter for maintaining high code quality in Python projects.

```bash
flake8 <directory_or_file>
```

2. `black` - An auto-formatter that enforces a consistent coding style.

```bash
black <directory_or_file> --diff --color --check
```

Here, `<directory_or_file>` refers to the directory or file you want to analyze.

## Unit Testing

Unit tests have been written for critical functions in the project using the `pytest` framework. The test files are located in the `tests/` directory and in the `conftest.py` file.

```bash
pytest tests/
```
This will automatically discover and run all test files in the directory.

## Contributions

Thank you for your interest in contributing to Cyshark!

If you want to contribute to the project you can do it by one of the following ways:

1. **Report issues or suggestions**
   Open a new [Issue](https://github.com/dfgp593/cyshark/issues) and describe the issue or the idea for improvement in a clear way. This can also include steps to reproduce the behavior if it applies.

2. **Send a Pull Request**
   - Fork the repository.
   - Create a new branch with a descriptive name:
      `git checkout -b feature/new-feature`
   - Make sure to follow the code conventions and to pass all the tests.
   - Send a Pull Request with a description of the changes done.

3. **Discuss new ideas or improvements**
   USe the [Discussions](https://github.com/tu-usuario/cyshark/discussions) section of the repository to propose changes or to ask questions.

> [!NOTE] 
> Before sending important changes, it is recommended to review the [CONTRIBUTING.md](CONTRIBUTING.md) file for additional details of the workflow and commits format.

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.
