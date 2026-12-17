# Thin wrapper; on Windows without make, run the python commands directly.
PY ?= python

.PHONY: test lint local deploy plan destroy prove-iam smoke

test:
	$(PY) -m pytest

lint:
	$(PY) -m ruff check . && $(PY) -m ruff format --check . && $(PY) -m mypy

local:
	$(PY) -m gateway.local

plan:
	$(PY) infra/deploy.py plan

deploy: plan
	$(PY) infra/deploy.py apply

prove-iam:
	$(PY) infra/deploy.py prove-iam

smoke:
	$(PY) infra/deploy.py smoke

destroy:
	$(PY) infra/deploy.py destroy --yes
