# The interop test host. Built by Cloud Build; no local Docker is needed.
FROM rust:1-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release -p mesh-test-host --bin mesh-test-host

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /src/target/release/mesh-test-host /mesh-test-host
ENV PORT=8080
EXPOSE 8080
ENTRYPOINT ["/mesh-test-host"]
