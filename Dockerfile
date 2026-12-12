# python:3.12-slim (Debian trixie), pinned by digest; iw pinned to the trixie version the Wi-Fi parser is tested against (a glob: arm64 ships the binNMU 6.9-1+b1)
FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7

ARG IW_VERSION=6.9-1*
RUN apt-get update \
 && apt-get install -y --no-install-recommends "iw=${IW_VERSION}" iproute2 \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 --home-dir /data --shell /usr/sbin/nologin whydrop \
 && mkdir -p /data && chown 10001:10001 /data

WORKDIR /app
COPY pyproject.toml uv.lock README.md requirements-web.txt ./
COPY src ./src
# web dependencies pinned with hashes (uv export), then whydrop itself without resolving anything else
RUN pip install --no-cache-dir --require-hashes -r requirements-web.txt \
 && pip install --no-cache-dir --no-deps . && rm -rf /root/.cache

USER 10001
ENV WHYDROP_DB_PATH=/data/whydrop.db PYTHONUNBUFFERED=1
VOLUME /data
ENTRYPOINT ["whydrop"]
CMD ["agent"]
