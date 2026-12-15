FROM python:3.15.3-slim-bookworm@sha256:703fe652e2a2e47adbeaad9e7513221004a80f013c7c2e01a5ddccf2854c43cc
RUN apt-get update && apt-get install -y --no-install-recommends nftables iproute2 openssl && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY rulemoor rulemoor
COPY tests tests
COPY tools tools
COPY deploy deploy
COPY pyproject.toml Dockerfile ./
CMD ["python", "-m", "tools.linux_validate"]
