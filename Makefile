.PHONY: setup setup-backend setup-frontend
.PHONY: check check-backend check-backend-static check-backend-tests check-evals
.PHONY: check-frontend check-frontend-tests check-frontend-static check-frontend-build check-terraform

setup: setup-backend setup-frontend

setup-backend:
	uv sync --locked

setup-frontend:
	cd frontend && npm ci

check: check-backend check-frontend

check-backend: check-backend-static check-backend-tests check-evals

check-backend-static:
	uv run --locked python dev/check_local_setup.py static

check-backend-tests:
	uv run --locked python dev/check_local_setup.py tests

check-evals:
	uv run --locked ruff check scripts/evaluate_rules.py evals
	uv run --locked black --check evals
	uv run --locked ty check evals
	uv run --locked mypy --cache-dir=/dev/null scripts/evaluate_rules.py
	uv run --locked mypy --cache-dir=/dev/null --strict evals/task_harness.py
	uv run --locked vulture evals/task_harness.py tests/test_task_evals.py --min-confidence 90
	uv run --locked bandit -q -ll -r scripts/evaluate_rules.py evals

check-frontend: check-frontend-tests check-frontend-static check-frontend-build

check-frontend-tests:
	cd frontend && npm run check:surface-coverage
	cd frontend && npm test

check-frontend-static:
	cd frontend && ./node_modules/.bin/eslint .
	cd frontend && npm run format:check
	cd frontend && ./node_modules/.bin/tsc --noEmit
	cd frontend && npm run deadcode
	cd frontend && npm run duplicates
	cd frontend && npm audit --audit-level=high

check-frontend-build:
	cd frontend && NEXT_PUBLIC_API_URL=http://localhost:8001 \
		NEXT_PUBLIC_SUPABASE_URL=https://example.supabase.co \
		NEXT_PUBLIC_SUPABASE_ANON_KEY=ci-placeholder-anon-key npm run build

check-terraform:
	shellcheck terraform/deploy.sh
	cd terraform && terraform fmt -check -recursive
	cd terraform && terraform init -backend=false -input=false -lockfile=readonly
	cd terraform && terraform validate
	cd terraform && terraform test -filter=tests/security.tftest.hcl
