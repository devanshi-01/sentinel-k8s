BINARY := bin/sentinel
IMAGE  ?= ghcr.io/k8s-sentinel/sentinel:v0.1.0

.PHONY: build run test vet docker-build deploy clean

build:
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o $(BINARY) ./cmd/sentinel

run:
	go run ./cmd/sentinel --mode=simulate --addr=:8080

vet:
	go vet ./...

test:
	go test -race -v ./...

docker-build:
	docker build -t $(IMAGE) .

deploy:
	kubectl apply -f config/crd/
	kubectl apply -f config/rbac/rbac.yaml
	kubectl apply -f config/manager/deployment.yaml
	kubectl apply -f config/samples/policy-default.yaml

clean:
	rm -rf bin/
