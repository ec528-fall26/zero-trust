# Everything the local tests need, so they run the same way on Windows, macOS
# and Linux.  The repository is mounted at /app when the container starts, so
# code changes do not need a rebuild.
#
# Pinned by digest.  To update, change both the tag and the digest.
FROM node:22.23.3-bookworm-slim@sha256:c3de60bf2f9dd0ac6370e6117950ff62d6e339527e7472301c9c78a017978392

RUN apt-get update \
  && apt-get install -y --no-install-recommends git python3 python3-venv \
  && rm -rf /var/lib/apt/lists/* \
  && git config --system --add safe.directory /app

COPY docker/tests-requirements.txt /tmp/requirements.txt
RUN python3 -m venv /opt/venv \
  && /opt/venv/bin/pip install --no-cache-dir --disable-pip-version-check -r /tmp/requirements.txt

# Node looks in /node_modules after /app/node_modules.  compose.yaml hides the
# host's copy, so packages from another operating system are never used.
COPY package.json package-lock.json /
RUN cd / && npm ci --ignore-scripts --no-audit --no-fund

# The runner compares these with the current files and says when to rebuild.
COPY package-lock.json docker/tests.Dockerfile docker/tests-requirements.txt /image-inputs/

ENV BENCH_IN_DOCKER=1 BENCH_PYTHON=/opt/venv/bin/python
WORKDIR /app
USER node
ENTRYPOINT ["node", "experiments/bench/run.mjs"]
CMD ["help"]
