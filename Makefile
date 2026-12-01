# Convenience targets. `make up` builds with version/commit/date baked in.
VERSION := $(shell cat VERSION)
COMMIT  := $(shell git rev-parse --short HEAD 2>/dev/null)
DATE    := $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
SOURCE  := $(shell git config --get remote.origin.url 2>/dev/null | sed -e 's#git@github.com:#https://github.com/#' -e 's#\.git$$##')
BUILD_ENV := APP_VERSION=$(VERSION) BUILD_COMMIT=$(COMMIT) BUILD_DATE=$(DATE) SOURCE_URL=$(SOURCE)

.PHONY: build up down logs setup-code test lint sample
build:
	$(BUILD_ENV) docker compose build
up:
	$(BUILD_ENV) docker compose up -d --build
down:
	docker compose down
logs:
	docker compose logs -f
setup-code:
	docker compose logs web | grep -A1 "setup code"
test:
	python -m pytest -q
lint:
	ruff check app tests scripts
sample:
	python3 scripts/send_sample_reports.py --host localhost --port 25 --days 30
