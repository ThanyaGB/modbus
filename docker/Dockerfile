FROM python:3.11-slim
RUN apt-get update && apt-get install -y --no-install-recommends iproute2 iptables tcpdump procps iputils-ping \
    && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir numpy==1.26.4
WORKDIR /app
COPY lab /app/lab
COPY docker/fw.sh /fw.sh
COPY docker/entrypoint.sh /entrypoint.sh
RUN sed -i "s/\r$//" /fw.sh /entrypoint.sh && chmod +x /fw.sh /entrypoint.sh
ENTRYPOINT ["/entrypoint.sh"]
