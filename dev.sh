#!/bin/sh
# Builds and tests in a container: no Go needed on the machine, the host network is not touched.
set -eu
cd "$(dirname "$0")"

# label=disable instead of :Z, to leave the SELinux labels of the project files alone.
in_go() {
	podman run --rm --security-opt label=disable \
		-v "$PWD:/src" -w /src \
		-v wgpanel-gomod:/go/pkg/mod -v wgpanel-gocache:/root/.cache/go-build \
		"$@"
}
# The same Go version as in the image.
image=$(sed -n 's/^FROM .*\(docker\.io\/library\/golang:[^ ]*\).*/\1/p' deploy/Containerfile)

case "${1:-}" in
build) in_go -e CGO_ENABLED=0 $image go build -trimpath -ldflags "-s -w" -buildvcs=false -o bin/wgpanel ./cmd/wgpanel ;;
lint) podman run --rm --security-opt label=disable -v "$PWD:/src" -w /src \
	-v wgpanel-gomod:/go/pkg/mod -v wgpanel-gocache:/root/.cache/go-build \
	docker.io/golangci/golangci-lint:v2.16.0 golangci-lint run ;;
test) in_go $image sh -c 'test -z "$(gofmt -l . | tee /dev/stderr)" && go vet -tags integration ./... && go test ./...' ;;
# SYS_ADMIN is for the tests themselves, to create network namespaces. The panel
# only needs NET_ADMIN, and the tests run it with nothing else.
integration) in_go --cap-add=NET_ADMIN,SYS_ADMIN --security-opt unmask=/proc/sys $image go test -count=1 -tags integration "./cmd/..." -v ;;
image) podman build -f deploy/Containerfile -t localhost/wgpanel:dev . ;;
lab) "$0" build && ./test/lab.sh ;;
browser) "$0" build && ./test/browser/run.sh ;;
go) shift; in_go $image go "$@" ;;
*) echo "Usage: $0 build | test | lint | integration | image | lab | browser | go <args>" >&2; exit 2 ;;
esac
