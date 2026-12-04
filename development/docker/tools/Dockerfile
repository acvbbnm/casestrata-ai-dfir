# The image the external tool adapters run in under CASESTRATA_TOOL_SANDBOX=docker: tshark (tshark, tshark_objects),
# yara, 7z, readpst, vol (vol3) and capa, as a user that is not root.
#
#   docker build -t casestrata-tools:latest docker/tools
#
# then name it for each adapter: CASESTRATA_TOOL_<ADAPTER>_IMAGE=casestrata-tools:latest (TSHARK, TSHARK_OBJECTS,
# VOL3, YARA, 7Z, READPST, CAPA) and CASESTRATA_TOOL_DOCKER=<the Docker client>. The engine never pulls or builds it,
# and keeps every run apart itself (--network=none --read-only --cap-drop=ALL, the copy read-only at /in).
FROM python:3.12-slim-bookworm

ENV DEBIAN_FRONTEND=noninteractive \
    HOME=/tmp \
    XDG_CACHE_HOME=/tmp \
    PYTHONDONTWRITEBYTECODE=1

# tshark, yara, 7z (p7zip-full), readpst (pst-utils)
RUN apt-get update && apt-get install -y --no-install-recommends \
      tshark \
      yara \
      p7zip-full \
      pst-utils \
      ca-certificates \
      curl \
      unzip \
    && rm -rf /var/lib/apt/lists/*

# Volatility 3 + Mandiant capa (pure Python, works under /tmp:noexec)
# + capa rules & FLIRT signatures baked in + vol3 symbol dirs pre-created for --read-only
RUN pip install --no-cache-dir volatility3 flare-capa \
    && mkdir -p /opt/capa-rules /opt/capa-sigs \
    && curl -fsSL https://github.com/mandiant/capa-rules/archive/refs/tags/v10.0.0.zip -o /tmp/capa-rules.zip \
    && unzip -q /tmp/capa-rules.zip -d /opt/capa-rules \
    && rm -f /tmp/capa-rules.zip \
    && curl -fsSL https://github.com/mandiant/capa/archive/refs/tags/v10.0.0.zip -o /tmp/capa-src.zip \
    && unzip -q /tmp/capa-src.zip 'capa-10.0.0/sigs/*' -d /opt/capa-sigs \
    && rm -f /tmp/capa-src.zip \
    && mv /usr/local/bin/capa /usr/local/bin/capa-real \
    && printf '#!/bin/sh\nexec /usr/local/bin/capa-real -r /opt/capa-rules/capa-rules-10.0.0 -s /opt/capa-sigs/capa-10.0.0/sigs "$@"\n' > /usr/local/bin/capa \
    && chmod +x /usr/local/bin/capa \
    && mkdir -p /usr/local/lib/python3.12/site-packages/volatility3/symbols/windows \
                /usr/local/lib/python3.12/site-packages/volatility3/symbols/linux \
                /usr/local/lib/python3.12/site-packages/volatility3/symbols/mac \
    && mv /usr/local/bin/vol /usr/local/bin/vol-real \
    && printf '#!/bin/sh\nmkdir -p /tmp/vol-cache\nexec /usr/local/bin/vol-real --cache-path /tmp/vol-cache "$@"\n' > /usr/local/bin/vol \
    && chmod +x /usr/local/bin/vol \
    && useradd -m -u 1000 dfir

USER dfir

# Sanity check every entrypoint as non-root user
RUN tshark --version >/dev/null \
    && yara --version >/dev/null \
    && 7z --help >/dev/null \
    && readpst -V >/dev/null \
    && vol -h >/dev/null \
    && capa --version >/dev/null
