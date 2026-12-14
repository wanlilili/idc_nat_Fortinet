VERSION ?= 1.6.0
DIST_ZIP := dist/idc_nat_fortinet-v$(VERSION).zip

.PHONY: all test build package clean

all: test build package

test:
	go test -v -count=1 ./...

build:
	GOOS=wasip1 GOARCH=wasm go build -trimpath -ldflags="-s -w" -buildmode=c-shared -o plugin.wasm .

package: build
	mkdir -p dist
	rm -f $(DIST_ZIP)
	zip -9 $(DIST_ZIP) plugin.json plugin.wasm

clean:
	rm -f plugin.wasm dist/*.zip
