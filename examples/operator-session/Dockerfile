# The example operator's controller, as a container image. Build from core's root (the module):
#   docker build -f examples/operator-session/Dockerfile -t kevaso-operator-session:dev .
FROM golang:1.27 AS build
WORKDIR /src
COPY . .
RUN GOWORK=off CGO_ENABLED=0 go build -trimpath -o /kevaso-operator-session ./examples/operator-session/cmd/kevaso-operator-session

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /kevaso-operator-session /kevaso-operator-session
ENTRYPOINT ["/kevaso-operator-session"]
