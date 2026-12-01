FROM python:3.12-slim

# Follow the current security updates from the base image's Debian repositories.
# hadolint ignore=DL3008
RUN apt-get update && apt-get install -y --no-install-recommends \
    tcpdump \
    libcap2-bin \
    libpcap-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Copy requirements file for the application
COPY requirements-runtime.txt /app/
RUN pip install --no-cache-dir -r requirements-runtime.txt \
    && mkdir -p /app/src /app/config /app/results \
    && setcap cap_net_raw,cap_net_admin+eip "$(readlink -f "$(command -v python3)")"
COPY src/ /app/src/

CMD ["python", "-u", "src/main.py"]
