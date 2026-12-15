# SPDX-License-Identifier: Apache-2.0
.PHONY: test demo bench
test:
	uv run pytest
demo:
	uv run python -m sim.demo
bench:
	uv run python -m bench.run_bench
