# Complete dependency image. The resulting /opt/dialer-venv is copied into
# the application bundle during packaging; no pip install is needed then.
ARG BASE_IMAGE
FROM ${BASE_IMAGE}

COPY backend/requirements.txt /tmp/dialer-requirements.txt

RUN set -eux; \
    python3 -m venv /opt/dialer-venv; \
    /opt/dialer-venv/bin/python3 -m pip install --no-cache-dir --upgrade pip; \
    CM_COMMIT="0857cbbf140c05c54688bdb2076c25eb8f3ddb89"; \
    CM_OK=0; \
    for attempt in 1 2 3 4 5; do \
      if curl -fL --connect-timeout 15 --max-time 300 \
        "https://codeload.github.com/mitshell/CryptoMobile/tar.gz/${CM_COMMIT}" \
        -o /tmp/CryptoMobile.tar.gz; then \
        CM_OK=1; \
        break; \
      fi; \
      sleep 3; \
    done; \
    [ "$CM_OK" = "1" ]; \
    /opt/dialer-venv/bin/python3 -m pip install --no-cache-dir /tmp/CryptoMobile.tar.gz; \
    grep -v '^git+https://github.com/mitshell/CryptoMobile.git' \
      /tmp/dialer-requirements.txt > /tmp/requirements-rest.txt; \
    /opt/dialer-venv/bin/python3 -m pip install --no-cache-dir --retries 5 --timeout 60 \
      -r /tmp/requirements-rest.txt; \
    rm -rf /tmp/dialer-requirements.txt /tmp/requirements-rest.txt \
      /tmp/CryptoMobile.tar.gz /root/.cache/pip

RUN set -eux; \
    VENV_SITE="$(/opt/dialer-venv/bin/python3 -c 'import site; print(site.getsitepackages()[0])')"; \
    echo "/usr/lib/python3/dist-packages" > "$VENV_SITE/dialer_system.pth"; \
    /opt/dialer-venv/bin/python3 -c "import gi; gi.require_version('Gst', '1.0'); from gi.repository import Gst; Gst.init(None); import sctp, pycrate_mobile, pycrate_asn1rt, CryptoMobile, fastapi, uvicorn; print('Python dependencies OK, GStreamer:', '.'.join(map(str, Gst.version())))"
