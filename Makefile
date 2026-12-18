VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)

.PHONY: build build-linux docker test demo clean

build:
	CGO_ENABLED=1 go build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o local-athena .

build-linux:
	scripts/build-linux.sh dist/local-athena $(VERSION)

docker:
	docker build --build-arg VERSION=$(VERSION) -t local-athena:dev .

test:
	go vet ./...
	go test ./...

demo: build
	./local-athena sample ./demo-logs --days 3 --rows 50000
	./local-athena ./demo-logs

clean:
	rm -rf local-athena dist demo-logs
