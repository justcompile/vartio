# Packages a vartio binary that's already built, so the image holds the same one as the release archive.
# Put it at image/vartio-linux-<arch> first; ci.yml shows how.
FROM gcr.io/distroless/static-debian13:nonroot

ARG TARGETARCH
COPY image/vartio-linux-${TARGETARCH} /usr/local/bin/vartio

# The usual 127.0.0.1 can't be reached from outside a container. Flags still win over these.
ENV HOME=/home/nonroot \
    VARTIO_LISTEN_HTTP=0.0.0.0:4318 \
    VARTIO_LISTEN_GRPC=0.0.0.0:4317 \
    VARTIO_METRICS_ADDR=0.0.0.0:9090
EXPOSE 4317 4318 9090

# A number, so that Kubernetes can tell it isn't root
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/vartio"]
