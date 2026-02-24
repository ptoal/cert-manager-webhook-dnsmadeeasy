FROM golang:1.23-alpine AS build

RUN apk add --no-cache ca-certificates git

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -o /webhook -ldflags='-w -s -extldflags "-static"' .

FROM alpine:3.21
RUN apk add --no-cache ca-certificates
COPY --from=build /webhook /usr/local/bin/webhook
USER 65534:65534
ENTRYPOINT ["webhook"]
