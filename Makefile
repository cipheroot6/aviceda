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
	@if [ -x .venv/bin/python ]; then \
		.venv/bin/python -m unittest discover -s backend/tests -p "test_*.py" -v; \
	else \
		python3 -m unittest discover -s backend/tests -p "test_*.py" -v; \
	fi
	cd dashboard && npm test

lint:
	cd vpn_parser && cargo clippy
	cd dashboard && npm run lint && npx tsc --noEmit