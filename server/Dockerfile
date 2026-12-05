ARG BASE_IMAGE=python:3.12-alpine@sha256:c5ba3deef00c7758561a0f03c26f44f10589263d40e732b8748e0d1f38f6dd89
FROM ${BASE_IMAGE}
RUN apk add --no-cache iproute2 nftables conntrack-tools
WORKDIR /opt/rogue
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY gateway.py record-padding.cnf ./
EXPOSE 4433/tcp
ENTRYPOINT ["env", "OPENSSL_CONF=/opt/rogue/record-padding.cnf", "python3", "/opt/rogue/gateway.py"]
