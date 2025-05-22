FROM python:3.12-slim

RUN apt-get update && apt-get install -y \
    tcpdump \
    libpcap-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY *.py requirements.txt /app/
RUN pip install --no-cache-dir -r requirements.txt

RUN setcap cap_net_raw,cap_net_admin+eip /usr/local/bin/python3.9

# Copiar .env por defecto (opcional)
COPY .env.example /app/.env

CMD ["python", "main.py"]