# A throwaway Docker host with gVisor, for machines where you do not want to
# change the real one. It must run --privileged, so use it for tests only.
FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl gnupg docker.io iptables python3 python3-pytest python3-pytest-xdist \
 && curl -fsSL https://gvisor.dev/archive.key | gpg --dearmor -o /usr/share/keyrings/gvisor.gpg \
 && echo "deb [arch=$(dpkg --print-architecture) signed-by=/usr/share/keyrings/gvisor.gpg] https://storage.googleapis.com/gvisor/releases release main" > /etc/apt/sources.list.d/gvisor.list \
 && apt-get update && apt-get install -y runsc && rm -rf /var/lib/apt/lists/*
COPY start.sh /start.sh
WORKDIR /repo
CMD ["sh", "/start.sh"]
