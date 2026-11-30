# The example operator's controller, as a container image. Build from core's root (the module):
#   docker build -f examples/operator-session/Dockerfile -t kevaso-operator-session:dev .
# The build runs on the builder's own CPU and cross-compiles: no emulation for other platforms.
FROM --platform=$BUILDPLATFORM golang:1.27 AS build
ARG TARGETOS=linux
ARG TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
COPY api/go.mod ./api/
COPY sdk/go.mod sdk/go.sum ./sdk/
RUN GOWORK=off go mod download
COPY . .
RUN GOWORK=off CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags=-s -o /kevaso-operator-session ./examples/operator-session/cmd/kevaso-operator-session

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /kevaso-operator-session /kevaso-operator-session
ENTRYPOINT ["/kevaso-operator-session"]
