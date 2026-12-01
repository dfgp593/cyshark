FROM python:3.12-slim

# Install utilities required by the attack simulator script
# Request libzstd1 explicitly to pick up the Debian fix for CVE-2026-124851.
# Leave APT versions unpinned to allow newer Debian security updates.
# hadolint ignore=DL3008
RUN apt-get update && apt-get install -y --no-install-recommends \
    procps \
    hping3 \
    nmap \
    goldeneye \
    iputils-ping \
    libzstd1 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Copy requirements file for the application
COPY requirements-runtime.txt /app/
RUN pip install --no-cache-dir -r requirements-runtime.txt

COPY src/attack_simulator.py /app/src/

ENTRYPOINT ["python", "src/attack_simulator.py"]
