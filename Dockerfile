FROM python:3.12-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    tcpdump \
    libcap2-bin \
    libpcap-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Copy requirements file for the application
COPY requirements.txt /app/
RUN pip install --no-cache-dir -r requirements.txt

# Copy basecode from src only
RUN mkdir -p /app/src /app/config /app/results
COPY src/ /app/src/

# Sniffing permissions
RUN setcap cap_net_raw,cap_net_admin+eip "$(readlink -f "$(command -v python3)")"

CMD ["python", "-u", "src/main.py"]