FROM python:3.12-slim

RUN apt-get update && apt-get install -y \
    tcpdump \
    libcap2-bin \
    libpcap-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Copy requirements file for the application
COPY requirements.txt /app/
RUN pip install --no-cache-dir -r requirements.txt

# Copy basecode from src only
RUN mkdir -p /app/src
COPY src/ /app/src
RUN mkdir -p /app/config /app/results 

# Sniffing permissions
RUN PYTHON_PATH=$(readlink -f $(which python3)) && \
    setcap cap_net_raw,cap_net_admin+eip ${PYTHON_PATH}

CMD ["python", "-u", "src/main.py"]