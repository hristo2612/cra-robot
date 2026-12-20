# cra-robot in a clean python:3.12-slim image, run as a non-root user.
#
#   docker build -t cra-robot .
#   docker run --rm --network none -v "$PWD:/work:ro" -v "$PWD/out:/out" cra-robot \
#       sbom /work -o /out/bundle --scanners none --resolve offline
#
# Stage 1 builds the wheel from the source; stage 2 installs only that wheel
# (and its two dependencies, pyyaml and packaging) plus git (read by `sbom`)
# and openssl (used by `audit-sros2` to check signatures and certificates).
# No SBOM scanner is bundled: pass existing scanner output with
# --scanner-input, or osv-scanner results to `vex` with --osv-json.
FROM python:3.12-slim AS build
WORKDIR /src
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip wheel --no-cache-dir --no-deps --wheel-dir /dist .

FROM python:3.12-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends git openssl \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --create-home --uid 10001 --user-group cra
COPY --from=build /dist /dist
RUN pip install --no-cache-dir /dist/*.whl && rm -rf /dist
# a read-only mount owned by another user is still a source tree to read
RUN git config --system --add safe.directory '*'
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER cra
WORKDIR /home/cra
ENTRYPOINT ["cra-robot"]
CMD ["--help"]
