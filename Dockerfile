FROM golang:1.22-alpine AS builder
WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -ldflags="-s -w" -o promptfence .

FROM alpine:3.19
RUN apk --no-cache add ca-certificates
WORKDIR /app
COPY --from=builder /app/promptfence .
COPY promptfence.yaml .
EXPOSE 4100
ENTRYPOINT ["./promptfence"]
CMD ["serve"]
