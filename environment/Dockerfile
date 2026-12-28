FROM rust:1.82.0-bookworm

RUN rustup component add clippy rustfmt \
 && apt-get update \
 && apt-get install -y --no-install-recommends python3 python3-pip git \
 && pip3 install --break-system-packages --no-cache-dir \
      "pytest==8.3.4" "PyYAML==6.0.2" "ruff==0.8.4" \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /task
COPY . /task
ENV CARGO_NET_OFFLINE=true
CMD ["bash", "audit/verify_all.sh"]
