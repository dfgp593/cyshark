FROM python:3.12-slim

# Install utilities required by the attack simulator script
# Follow the current security updates from the base image's Debian repositories.
# hadolint ignore=DL3008
RUN apt-get update && apt-get install -y --no-install-recommends \
    procps \
    hping3 \
    nmap \
    goldeneye \
    iputils-ping \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Copy requirements file for the application
COPY requirements-runtime.txt /app/
RUN pip install --no-cache-dir -r requirements-runtime.txt

COPY src/attack_simulator.py /app/src/

ENTRYPOINT ["python", "src/attack_simulator.py"]
