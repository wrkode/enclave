# Builds a static enclave for the platform asked for and puts it in an image with nothing else.
# The build stage runs on that platform's own toolchain, natively or under emulation.
FROM rust:1-alpine AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
ARG TARGETARCH
# Alpine's default target is musl with static linking; the readelf check fails the build
# if the result ever needs a dynamic loader.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target,id=enclave-target-${TARGETARCH} \
    cargo build --release --locked \
 && cp target/release/enclave /enclave \
 && ! readelf -lW /enclave | grep -q INTERP \
 && mkdir /store

# `docker build --target binary --output <dir> .` writes only the binary.
FROM scratch AS binary
COPY --from=build /enclave /enclave

FROM scratch
LABEL org.opencontainers.image.title="enclave" \
      org.opencontainers.image.description="Serves a content store of images, charts and files where there is no network" \
      org.opencontainers.image.source="https://github.com/wrkode/enclave" \
      org.opencontainers.image.licenses="Apache-2.0"
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /enclave /enclave
COPY --from=build --chown=65532:65532 /store /store
ENV ENCLAVE_STORE=/store
USER 65532:65532
VOLUME /store
EXPOSE 5000 8080
ENTRYPOINT ["/enclave"]
