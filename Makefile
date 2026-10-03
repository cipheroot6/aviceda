.PHONY: all build build-dev backend dashboard setup-ns test lint

all: build
	@make -j2 backend dashboard

build:
	cd vpn_parser && maturin develop --release

build-dev:
	cd vpn_parser && maturin develop

backend:
	cd backend && source ../.venv/bin/activate && \
	uvicorn main:app --port 8000 --reload

dashboard:
	cd dashboard && NEXT_TELEMETRY_DISABLED=1 npm run dev

setup-ns:
	sudo bash scripts/setup-netns.sh

test:
	cd vpn_parser && cargo test

lint:
	cd vpn_parser && cargo clippy
	cd dashboard && npx next lint