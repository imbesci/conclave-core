# conclave-core

The `core` namespace of Conclave, the multiplayer-agents platform: the label model, policy, spaces and epochs, and the credential broker. Every other repo depends on the contracts defined here.

**The one rule:** data may flow to a destination only if every reader of that destination can read the data. A room, a division space, an agent's context, a sandbox and an email are all destinations.

## Layout

| Path | What it is |
| --- | --- |
| `packages/conclave-labels` | Labels (`all_of` + `any_of`), audiences, the per-person rule, permitted sets. Pure Python, property-tested. |
| `packages/conclave-contracts` | Pydantic wire contracts (task tokens, epochs, labeled MCP results). JSON Schemas in `schemas/` for the TypeScript agents repo. |
| `packages/conclave-db` | Connection pool (RDS IAM auth on AWS), SQL migrations, service-to-service auth (static token locally, Kubernetes TokenReview on EKS). |
| `packages/conclave-policy` | Label catalog, epoch scope computation, flow checks, Cedar policies for admission and tool use. |
| `packages/conclave-service` | FastAPI app factory: health checks, service auth, OpenTelemetry (IDs and metadata only, never content). |
| `services/session-svc` | Spaces, membership, epochs, entitlement events, tasks, read log & click-to-verify citations, delivery, messages, artifacts, multi-stage approvals, playbook scheduler, and Teams/Slack channel bridges. |
| `services/policy-svc` | Label interning, permitted sets and flow checks for other repos. |
| `services/broker-svc` | Mints 5-minute, audience-bound task tokens per tool call; JWKS for MCP servers. KMS-signed on AWS. |
| `deploy/helm/conclave-core` | One chart, three Deployments from one image, a migration Job and default-deny network policy. |

## How the pieces fit

- **Epochs.** A space's scope is fixed for the life of an epoch. In private rooms any membership or entitlement change starts a new epoch, computed from who is there now. Division spaces declare their scope through an admission policy, so joins and leaves change nothing.
- **Label interning.** Every distinct `(all_of, any_of)` combination is stored once. Policy is evaluated per distinct label, once per epoch; stores filter by plain set membership on the permitted label IDs.
- **Personal groups.** Each person implicitly holds `user:<id>`, so systems with per-user ACLs express "readable by these people" as an ordinary `any_of` label.
- **Tasks.** A task is pinned to its epoch. A child task's scope can only narrow its parent's. Delivery posts to the room only when the room is still in the task's epoch; otherwise the result goes privately to the requester, who can re-run it.
- **Broker.** Checks the task is running and its epoch wasn't revoked, the tool is in the task's scope, and Cedar lets the requester use the tool. Every mint and denial is logged for the maze view.

## Run locally

Needs Python 3.12+, [uv](https://docs.astral.sh/uv/) and PostgreSQL 16 with pgvector. The `conclave-platform` repo brings everything up together; to work on core alone:

```bash
uv sync --all-packages
createdb conclave_app && uv run conclave-db migrate
uv run uvicorn session_svc.app:app --port 8101 &
uv run uvicorn policy_svc.app:app --port 8102 &
uv run uvicorn broker_svc.app:app --port 8103 &
```

## Test

```bash
uv run pytest            # unit + property tests, then integration tests against $CONCLAVE_TEST_PG
```

The integration suite walks the design's scenario with A {1,2,3} and B {1,2,4}: room scope, information barriers, scoped tokens and narrowing children, a join that starts a new epoch, delivery back to the requester, a revocation that cancels work and refuses tokens, a division space's declared scope, and requester-only approvals.

## Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `CONCLAVE_APP_DB_URL` | `postgresql://postgres@localhost:5432/conclave_app` | App database |
| `CONCLAVE_APP_DB_IAM` | `0` | `1` = RDS IAM auth tokens instead of a password |
| `CONCLAVE_SERVICE_AUTH` | `static` | `static` (dev shared token) or `k8s` (TokenReview) |
| `CONCLAVE_LABEL_MODE` | `per_person` | `per_person` or `strict` intersection |
| `CONCLAVE_BROKER_KMS_KEY_ID` | unset | KMS key for signing; unset = local ES256 key file |
| `CONCLAVE_MCP_AUDIENCE_BASE` | `https://mcp.conclave.internal/` | Token audience prefix; audience = base + server |
