FROM golang:1.26.12-alpine AS build
RUN apk add --no-cache git build-base
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . ./
RUN CGO_ENABLED=0 go build -o /out/kissops ./cmd/kissops

FROM alpine:3.20
RUN apk add --no-cache ca-certificates && mkdir /data
COPY --from=build /out/kissops /usr/local/bin/kissops
EXPOSE 8080
CMD ["kissops"]
