FROM golang:1.26-alpine AS builder
WORKDIR /app

COPY go.mod go.sum* ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -o /keywatch-api ./cmd/server

FROM alpine:3.21
RUN apk add --no-cache ca-certificates tzdata
WORKDIR /app
COPY --from=builder /keywatch-api /app/keywatch-api
COPY migrations /app/migrations

EXPOSE 8080
ENTRYPOINT ["/app/keywatch-api"]
