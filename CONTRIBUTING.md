# Contributing to Tessivarn

Thank you for your interest in contributing to `tessivarn-runtime`.

## Development Setup

```bash
python -m venv .venv
source .venv/bin/activate  # On Windows: .\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
cd frontend && npm install && cd ..
```

## Quality Checks Before Submitting a PR

1. Lint Python code with Ruff:
   ```bash
   ruff check backend simulations benchmarks tests
   ```
2. Run tests and verify coverage (>= 80%):
   ```bash
   pytest --cov=backend --cov=simulations --cov-report=term-missing
   ```
3. Verify frontend TypeScript compilation and Vite production build:
   ```bash
   cd frontend && npm run build
   ```
4. Never commit `.env` files, API tokens, database files (`*.db`), or local virtual environments.
