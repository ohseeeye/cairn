FROM --platform=$BUILDPLATFORM golang:1.27-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY *.go ./
COPY assets ./assets
COPY internal ./internal
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
ARG COMMIT=
ARG BUILD_DATE=
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath \
    -ldflags="-s -w -X main.buildVersion=${VERSION} -X main.buildCommit=${COMMIT} -X main.buildDate=${BUILD_DATE}" \
    -o /cairn .
RUN mkdir -p /runtime/data /runtime/tmp && chown 65532:65532 /runtime/data && chmod 1777 /runtime/tmp

FROM alpine:3.21 AS ci
RUN apk add --no-cache ca-certificates docker-cli docker-cli-buildx
COPY --from=build /cairn /cairn
COPY --from=build /runtime/ /
USER 65532:65532
EXPOSE 5000
VOLUME /data
STOPSIGNAL SIGTERM
ENTRYPOINT ["/cairn"]
CMD ["-listen", "0.0.0.0:5000", "-data", "/data"]

FROM scratch
COPY --from=build /cairn /cairn
COPY --from=build /runtime/ /
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
USER 65532:65532
EXPOSE 5000
VOLUME /data
STOPSIGNAL SIGTERM
ENTRYPOINT ["/cairn"]
CMD ["-listen", "0.0.0.0:5000", "-data", "/data"]
