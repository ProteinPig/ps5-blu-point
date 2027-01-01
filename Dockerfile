# Blu-Point 14.00 Native GPU (proteinpig fork) — exploit host image.
#
# Single-repo layout: the exploit source lives at the repo root; the docker
# deployment files (this Dockerfile, docker-compose.yml, entrypoint.sh,
# .env.example, payloads/) are in the same repo (branch 14.00-native-gpu).
#
# Python stdlib + numpy (gpu_native.py DST-scan imports numpy); iproute2 for
# interface setup, iputils-ping for the standby / cold-boot liveness checks.

FROM python:3.12-slim-bookworm

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

RUN apt-get update \
 && apt-get install -y --no-install-recommends iproute2 iputils-ping \
 && rm -rf /var/lib/apt/lists/* \
 && pip install --no-cache-dir numpy

WORKDIR /app

# Exploit source: exploit.py, gpu_native.py, poc.py, offsets.py, rop.py,
# kaslr_leak.py, chains/, external/, probe757_payload.elf, tools/.
COPY . /app/

COPY entrypoint.sh /usr/local/bin/blupoint-entrypoint
RUN chmod 0755 /usr/local/bin/blupoint-entrypoint

ENTRYPOINT ["/usr/local/bin/blupoint-entrypoint"]
