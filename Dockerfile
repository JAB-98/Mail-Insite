FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 DATA_DIR=/data INSTALL_METHOD=docker
WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt

# cloudflared, for the built-in Cloudflare Tunnel connector (Settings, Access)
ARG TARGETARCH=amd64
ARG CLOUDFLARED_VERSION=2024.12.2
ADD --chmod=755 https://github.com/cloudflare/cloudflared/releases/download/${CLOUDFLARED_VERSION}/cloudflared-linux-${TARGETARCH} /usr/local/bin/cloudflared

COPY VERSION ./
COPY app ./app
COPY scripts ./scripts

# Build information shown in the footer and About page
ARG APP_VERSION=""
ARG BUILD_COMMIT=""
ARG BUILD_DATE=""
ARG SOURCE_URL=""
ENV APP_VERSION=${APP_VERSION} BUILD_COMMIT=${BUILD_COMMIT} BUILD_DATE=${BUILD_DATE} SOURCE_URL=${SOURCE_URL}

LABEL org.opencontainers.image.title="DMARC Monitor" \
      org.opencontainers.image.description="DMARC and SMTP TLS (TLS-RPT) report monitoring with a built-in SMTP receiver" \
      org.opencontainers.image.revision=${BUILD_COMMIT} \
      org.opencontainers.image.created=${BUILD_DATE} \
      org.opencontainers.image.source=${SOURCE_URL} \
      org.opencontainers.image.licenses="Apache-2.0"

RUN useradd --system --uid 10001 dmarc && mkdir -p /data && chown dmarc /data
USER dmarc
VOLUME ["/data"]

EXPOSE 8080 2525 4465
# Forwarded headers are trusted only from TRUSTED_PROXIES (default 127.0.0.1,::1; see app/proxies.py)
ENV WEB_PORT=8080 ACME_HTTP_PORT=0
CMD ["python", "-m", "app.serve"]
