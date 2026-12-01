FROM python:3.12-slim

# Request libzstd1 explicitly to pick up the Debian fix for CVE-2026-124851.
# Leave APT versions unpinned to allow newer Debian security updates.
# hadolint ignore=DL3008
RUN apt-get update && apt-get install -y --no-install-recommends \
    tcpdump \
    libcap2-bin \
    libpcap-dev \
    libzstd1 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Copy requirements file for the application
COPY requirements-runtime.txt /app/
RUN pip install --no-cache-dir -r requirements-runtime.txt \
    && mkdir -p /app/src /app/config /app/results \
    && setcap cap_net_raw,cap_net_admin+eip "$(readlink -f "$(command -v python3)")"
COPY src/ /app/src/

CMD ["python", "-u", "src/main.py"]
