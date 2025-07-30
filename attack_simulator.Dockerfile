FROM python:3.12-slim

# Install utilities required by the attack simulator script
RUN apt-get update && apt-get install -y --no-install-recommends \
    procps \
    hping3 \
    nmap \
    goldeneye \
    iputils-ping \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Copy requirements file for the application
COPY requirements.txt /app/
RUN pip install --no-cache-dir -r requirements.txt

# Copy basecode from src only
RUN mkdir -p /app/src
COPY src/attack_simulator.py /app/src

ENTRYPOINT ["python", "src/attack_simulator.py"]
