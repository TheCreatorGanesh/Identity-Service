# CI/CD & GitHub Actions Configuration

All GitHub Actions workflows in `.github/workflows/` are **100% configuration-driven**—no settings are hardcoded in workflow YAML. Every value is read from **GitHub Repository Variables** (`${{ vars.* }}`).

---

## 📋 Workflows Overview

| Workflow | File | Triggers | Purpose |
| :--- | :--- | :--- | :--- |
| **Build & Unit Tests** | `ci-unit-tests.yml` | PR, push to `main`, manual | Restores, builds, runs unit tests with coverage, uploads artifacts, and posts a sticky PR summary comment |
| **API Integration Tests** | `ci-integration-tests.yml` | PR, push to `main`, manual | Starts `postgres:17-alpine` & `IdentityService.API` (or targets `dev`/`stg` via `workflow_dispatch`), runs black-box integration tests, and uploads `.trx` results |
| **Code Formatting** | `code-formatting.yml` | PR, push to `main`, manual | Enforces `dotnet format --verify-no-changes` |
| **Security & Compliance** | `security.yml` | PR, push to `main`, weekly cron, manual | Runs Gitleaks secret scanning, NuGet CVE audit, and CodeQL SAST analysis |
| **Release Drafter** | `release-drafter.yml` | PR, push to `main`, manual | Auto-labels PRs and maintains a Draft GitHub Release with categorized changelog notes |
| **Docker & GHCR** | `docker-ghcr.yml` | PR, published release, manual | Builds & scans PR images with Trivy; publishes multi-arch images to `ghcr.io` on release |

---

## ⚙️ Required GitHub Repository Variables

Add these under **GitHub Repository → Settings → Secrets and variables → Actions → Variables** (**Repository variables** tab).

### 1. Shared (.NET & Runner)

| Variable | Value | Used By |
| :--- | :--- | :--- |
| `RUNNER_OS` | `ubuntu-latest` | All workflows |
| `DOTNET_VERSION` | `10.0.x` | `ci-unit-tests`, `code-formatting`, `security` |
| `SOLUTION_FILE` | `IdentityService.slnx` | `ci-unit-tests`, `code-formatting`, `security` |
| `BUILD_CONFIGURATION` | `Release` | `ci-unit-tests`, `security` |

### 2. Unit Tests & Coverage (`ci-unit-tests.yml`)

| Variable | Value | Description |
| :--- | :--- | :--- |
| `UNIT_TEST_PROJECT` | `tests/IdentityService.UnitTests/IdentityService.UnitTests.csproj` | Unit test `.csproj` path |
| `TEST_RESULTS_DIR` | `tests/IdentityService.UnitTests/TestResults` | Directory for `.trx` and coverage output |
| `COVERLET_SETTINGS` | `coverlet.runsettings` | Coverlet runsettings file |
| `TRX_LOG_FILE` | `unit-tests.trx` | TRX test report filename |
| `COVERAGE_FILE_NAME` | `coverage.cobertura.xml` | Cobertura coverage report filename |
| `SUMMARY_SCRIPT` | `.github/scripts/generate-test-summary.js` | Node script generating PR summary markdown |
| `SUMMARY_OUTPUT_FILE` | `test-summary.md` | Output markdown filename for PR comment |
| `PR_COMMENT_TAG` | `<!-- unit-test-coverage-summary -->` | HTML marker for sticky PR comment updates |
| `COVERAGE_THRESHOLD` | `80.0` | Minimum required line coverage percentage |
| `UNIT_TEST_ARTIFACT_NAME` | `unit-test-results` | Uploaded workflow artifact name |
| `ARTIFACT_RETENTION_DAYS` | `7` | Artifact retention period (days) |

### 3. Code Formatting (`code-formatting.yml`)

| Variable | Value | Description |
| :--- | :--- | :--- |
| `FORMAT_SEVERITY` | `error` | Minimum diagnostic severity (`info`, `warn`, `error`) |
| `FORMAT_VERBOSITY` | `normal` | `dotnet format` output verbosity |

### 4. Security & Compliance (`security.yml`)

| Variable | Value | Description |
| :--- | :--- | :--- |
| `CODEQL_LANGUAGES` | `csharp` | CodeQL target language(s) |
| `CODEQL_QUERIES` | `security-extended` | CodeQL query suite |
| `CODEQL_CATEGORY` | `/language:csharp` | CodeQL SARIF analysis category |

### 5. Release Drafter (`release-drafter.yml`)

| Variable | Value | Description |
| :--- | :--- | :--- |
| `RELEASE_DRAFTER_CONFIG` | `release-drafter.yml` | Config filename inside `.github/` |

### 6. Docker & GHCR Publishing (`docker-ghcr.yml`)

| Variable | Value | Description |
| :--- | :--- | :--- |
| `DOCKER_REGISTRY` | `ghcr.io` | Target container registry |
| `DOCKER_IMAGE_NAME` | `TheCreatorGanesh/Identity-Service` | Repository image name (lowercased automatically by `metadata-action`) |
| `DOCKER_PR_IMAGE_NAME` | `identity-service` | Local lowercase tag name for PR verification builds |
| `DOCKERFILE_PATH` | `src/IdentityService.API/Dockerfile` | Path to API Dockerfile |
| `DOCKER_BUILD_CONTEXT` | `.` | Docker build context |
| `DOCKER_PLATFORMS` | `linux/amd64,linux/arm64` | Multi-arch platforms for release pushes |
| `TRIVY_FORMAT` | `sarif` | Trivy scan output format |
| `TRIVY_OUTPUT_FILE` | `trivy-results.sarif` | Trivy SARIF report filename |
| `TRIVY_SEVERITY` | `CRITICAL,HIGH` | Severities reported by Trivy |

### 7. API Integration Tests (`ci-integration-tests.yml`)

| Variable | Value | Description |
| :--- | :--- | :--- |
| `INTEGRATION_API_PROJECT` | `src/IdentityService.API/IdentityService.API.csproj` | API `.csproj` path started for local PR/`main` runs |
| `INTEGRATION_TEST_PROJECT` | `tests/IdentityService.IntegrationTests/IdentityService.IntegrationTests.csproj` | Integration test `.csproj` path |
| `INTEGRATION_TEST_RESULTS_DIR` | `tests/IdentityService.IntegrationTests/TestResults` | Directory for `.trx` integration test output |
| `INTEGRATION_TRX_LOG_FILE` | `integration-tests.trx` | TRX test report filename |
| `INTEGRATION_TEST_ARTIFACT_NAME` | `integration-test-results` | Uploaded workflow artifact name |
| `INTEGRATION_API_PORT` | `8081` | Local API port used during CI runs |
| `INTEGRATION_POSTGRES_DB` | `IdentityManagement` | PostgreSQL database name for `postgres:17-alpine` |
| `INTEGRATION_POSTGRES_USER` | `postgres` | PostgreSQL username for `postgres:17-alpine` |
| `INTEGRATION_IDENTITY_PROVIDER` | `LocalStub` | Identity provider mode for local CI (`LocalStub` or `Firebase`) |
| `INTEGRATION_TEST_EMAIL` | `test@rest.com` | Test account email for integration tests |
| `INTEGRATION_DEV_API_URL` | `https://...` | Optional base URL for `workflow_dispatch` `dev` target |
| `INTEGRATION_STG_API_URL` | `https://...` | Optional base URL for `workflow_dispatch` `stg` target |

#### Optional Repository Secrets (`ci-integration-tests.yml`)

| Secret | Description |
| :--- | :--- |
| `INTEGRATION_POSTGRES_PASSWORD` | PostgreSQL password for local CI service container (defaults to `postgres` if unset) |
| `INTEGRATION_TEST_PASSWORD` | Test account password (defaults to `Password123!` for `LocalStub`; required for remote `dev`/`stg` runs) |
| `FIREBASE_API_KEY` | Firebase Web API Key if `INTEGRATION_IDENTITY_PROVIDER` is set to `Firebase` |

---

## 🚀 Quick CLI Setup

To provision all 30 Repository Variables via GitHub CLI (`gh`):

```bash
gh variable set RUNNER_OS --body "ubuntu-latest"
gh variable set DOTNET_VERSION --body "10.0.x"
gh variable set SOLUTION_FILE --body "IdentityService.slnx"
gh variable set BUILD_CONFIGURATION --body "Release"
gh variable set UNIT_TEST_PROJECT --body "tests/IdentityService.UnitTests/IdentityService.UnitTests.csproj"
gh variable set TEST_RESULTS_DIR --body "tests/IdentityService.UnitTests/TestResults"
gh variable set COVERLET_SETTINGS --body "coverlet.runsettings"
gh variable set TRX_LOG_FILE --body "unit-tests.trx"
gh variable set COVERAGE_FILE_NAME --body "coverage.cobertura.xml"
gh variable set SUMMARY_SCRIPT --body ".github/scripts/generate-test-summary.js"
gh variable set SUMMARY_OUTPUT_FILE --body "test-summary.md"
gh variable set PR_COMMENT_TAG --body "<!-- unit-test-coverage-summary -->"
gh variable set COVERAGE_THRESHOLD --body "80.0"
gh variable set UNIT_TEST_ARTIFACT_NAME --body "unit-test-results"
gh variable set ARTIFACT_RETENTION_DAYS --body "7"
gh variable set FORMAT_SEVERITY --body "error"
gh variable set FORMAT_VERBOSITY --body "normal"
gh variable set CODEQL_LANGUAGES --body "csharp"
gh variable set CODEQL_QUERIES --body "security-extended"
gh variable set CODEQL_CATEGORY --body "/language:csharp"
gh variable set RELEASE_DRAFTER_CONFIG --body "release-drafter.yml"
gh variable set DOCKER_REGISTRY --body "ghcr.io"
gh variable set DOCKER_IMAGE_NAME --body "TheCreatorGanesh/Identity-Service"
gh variable set DOCKER_PR_IMAGE_NAME --body "identity-service"
gh variable set DOCKERFILE_PATH --body "src/IdentityService.API/Dockerfile"
gh variable set DOCKER_BUILD_CONTEXT --body "."
gh variable set DOCKER_PLATFORMS --body "linux/amd64,linux/arm64"
gh variable set TRIVY_FORMAT --body "sarif"
gh variable set TRIVY_OUTPUT_FILE --body "trivy-results.sarif"
gh variable set TRIVY_SEVERITY --body "CRITICAL,HIGH"
```
