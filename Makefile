.PHONY: all build build-dev backend dashboard setup-ns

all: build
	@make -j2 backend dashboard

build:
	cd vpn_parser && PYO3_USE_ABI3_FORWARD_COMPATIBILITY=1 maturin develop --release

build-dev:
	cd vpn_parser && PYO3_USE_ABI3_FORWARD_COMPATIBILITY=1 maturin develop

backend:
	cd backend && source ../.venv/bin/activate && \
	uvicorn main:app --port 8000 --reload

dashboard:
	cd dashboard && npm run dev

setup-ns:
	sudo bash scripts/setup-netns.sh