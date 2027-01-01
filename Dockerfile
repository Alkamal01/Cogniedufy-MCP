# Builds the CogniEdufy personal-mode connector or the institution hub.
#   docker build --build-arg BIN=cogniedufy-connector -t cogniedufy-connector .
#   docker build --build-arg BIN=cogniedufy-hub -t cogniedufy-hub .
FROM rust:1-bookworm AS build
ARG BIN=cogniedufy-connector
WORKDIR /src
COPY . .
RUN cargo build --release --locked --bin "$BIN" && cp "target/release/$BIN" /app

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /app /app
ENV PORT=8080
EXPOSE 8080
USER nonroot
ENTRYPOINT ["/app"]
