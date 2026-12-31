.PHONY: fetch build repro inventory audit test smoke update benchmark release
fetch:
	nix build --no-link .\#fetch .\#builder

build:
	nix build --offline .\#appimage
	mkdir -p dist
	cp -Lf result/* dist/
	chmod +x dist/REA-x86_64.AppImage
	cd dist && sha256sum -c SHA256SUMS

repro: build
	nix build --offline --rebuild --no-link .\#firmware.scanner
	nix build --offline --rebuild --no-link .\#firmware
	nix build --offline --rebuild --no-link .\#appimage

inventory:
	python3 scripts/catalog.py

audit:
	python3 scripts/catalog.py --release

test:
	python3 -m unittest discover -s tests -v
	nix flake check

smoke:
	scripts/test-image.sh dist/REA-x86_64.AppImage ubuntu:22.04
	scripts/test-image.sh dist/REA-x86_64.AppImage debian:12-slim

update:
	python3 scripts/update.py

benchmark:
	python3 scripts/benchmark.py --matrix

release: test build smoke audit
	@echo 'Candidate tested locally. A version tag on main triggers a fresh build and release.'
