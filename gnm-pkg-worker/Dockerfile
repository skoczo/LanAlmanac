# Stage 1: Build static Go binary
FROM golang:1.23-bookworm@sha256:167053a2bb901972bf2c1611f8f52c44d5fe7e762e5cab213708d82c421614db AS builder

ARG WORKER_VERSION=0.1.0-dev

WORKDIR /src
COPY go.mod go.sum* ./
COPY cmd/ ./cmd/
COPY internal/ ./internal/

RUN go mod tidy && go mod download

RUN CGO_ENABLED=0 GOOS=linux go build \
    -trimpath \
    -ldflags="-s -w -X main.workerVersion=${WORKER_VERSION}" \
    -o /out/pkg-worker \
    ./cmd/worker

# Stage 2: Optional test target (skipped during default BuildKit image build)
FROM builder AS test
RUN go vet ./... && go test -v -race -cover ./...

# Stage 3: Optional go.mod/go.sum export target
FROM scratch AS mod
COPY --from=builder /src/go.mod /go.mod
COPY --from=builder /src/go.sum /go.sum

# Stage 4: Minimal distroless runtime (non-root, no shell)
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab

USER nonroot:nonroot
COPY --from=builder /out/pkg-worker /pkg-worker

EXPOSE 8081
ENTRYPOINT ["/pkg-worker"]
