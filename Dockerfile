FROM ubuntu:24.04
RUN apt-get update && apt-get install -y --no-install-recommends \
    libcurl4t64 libssl3t64 libstdc++6 ca-certificates && rm -rf /var/lib/apt/lists/*
COPY bin/randomx-cifra /randomx-cifra
COPY licenses /licenses
WORKDIR /data
USER 65532:65532
ENTRYPOINT ["/randomx-cifra"]
CMD ["--help"]
