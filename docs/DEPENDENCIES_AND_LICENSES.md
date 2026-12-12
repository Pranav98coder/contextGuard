# Dependencies and licences

All runtime and development components are open source. Versions are pinned in `code/requirements.txt` /
`code/constraints.txt` and in the `package-lock.json` files of `code/src/frontend`, `code/test/e2e` and
`code/integrations/vscode`.

| Component | Version | Licence | Use |
|---|---|---|---|
| Python | 3.12 | PSF-2.0 | runtime |
| FastAPI | 0.165.1 | MIT | REST API, SSE |
| Uvicorn | 0.55.0 | BSD-3-Clause | ASGI server |
| Pydantic | 2.14.4 | MIT | request models |
| PyYAML | 6.0.4 | MIT | policy and IaC parsing (`safe_load` only) |
| Bandit | 1.9.4 | Apache-2.0 | second-opinion Python scanner |
| pytest | 9.1.1 | MIT | tests |
| HTTPX | 0.29.0 | BSD-3-Clause | API tests (FastAPI TestClient) |
| SQLAlchemy, pydantic-settings, email-validator | 2.1.9 / 2.16.4 / 2.4.0 | MIT / MIT / Unlicense | in the image only so fix verification can run a scanned FastAPI service's own tests |
| SQLite | bundled with Python | Public domain | scans, decision memory, audit log |
| React / React DOM | 19.3 | MIT | UI |
| Vite, @vitejs/plugin-react | 7.3 / 5.2 | MIT | UI build |
| Playwright (@playwright/test) | 1.63.0 | Apache-2.0 | UI end-to-end tests |
| Node.js | 22 | MIT | UI build (Docker stage 1 only), extension build |
| TypeScript | 5.9 | Apache-2.0 | VS Code extension (build only) |
| @types/vscode | 1.90 | MIT | VS Code extension (build only) |
| @vscode/vsce | 3.9 | MIT | packages the extension as `.vsix` (build only) |
| GitHub Actions: checkout, setup-python, setup-node, upload-artifact (v7), codeql-action/upload-sarif (v4) | see workflows | MIT | CI and the security gate |
| Docker base images | `python:3.12-slim`, `node:22-alpine` | PSF / MIT + distro licences | container |
| Ollama (optional) | latest | MIT | local LLM runtime for explanations |
| Suggested model (optional) | `qwen2.5-coder:7b` | Apache-2.0 | explanations only |

## Data

| Data | Source | Licence / note |
|---|---|---|
| `code/src/sample_data/**` | written for this project | synthetic; contains deliberately vulnerable code and **fake** credentials |
| `code/src/contextguard/data/advisories.json` | facts from public CVE/GHSA records (identifiers, affected ranges, fixed versions), hand-curated | public vulnerability facts, cited by ID |
| `code/src/contextguard/data/policy.yaml` | written for this project | same as the project |

| `code/src/contextguard/data/ground_truth/*.json` | written for this project from manual review | same as the project |

No production data, customer information or confidential code is used, and no external service is called at runtime.
Archives of other repositories placed in `repo-archives/` are ignored by git and are never committed.
