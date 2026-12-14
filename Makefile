PYTHON ?= python3
.PHONY: test demo

.bin/xray: fetch.py
	$(PYTHON) fetch.py

test:
	$(PYTHON) -m unittest -v

demo: .bin/xray
	$(PYTHON) watch.py demo .run/$(shell date +%s)
