# conclave-core

The `core` namespace of Conclave, the multiplayer-agents platform: the label model, policy, spaces and epochs, and the credential broker. Every other repo depends on the contracts defined here.

**The one rule:** data may flow to a destination only if every reader of that destination can read the data. A room, a division space, an agent's context, a sandbox and an email are all destinations.

Writing code here? Follow [AGENTS.md](AGENTS.md).

## Layout

| Path | What it is |
| --- | --- |
| `packages/conclave-labels` | Labels (`all_of` + `any_of`), audiences, the per-person rule, permitted sets. Pure Python, property-tested. |
| `packages/conclave-contracts` | Pydantic wire contracts (task tokens, epochs, labeled MCP results). JSON Schemas in `schemas/` for the TypeScript agents repo. |
| `packages/conclave-db` | Connection pool (RDS IAM auth on AWS), SQL migrations, service-to-service auth (static token locally, Kubernetes TokenReview on EKS). |
| `packages/conclave-policy` | Label catalog, epoch scope computation, flow checks, Cedar policies for admission and tool use. |
| `packages/conclave-service` | FastAPI app factory: health checks, service auth, OpenTelemetry (IDs and metadata only, never content). |
| `services/session-svc` | Spaces, membership, epochs, entitlement events, tasks, read log & click-to-verify citations, delivery, messages, artifacts, multi-stage approvals, agent questions, playbook scheduler, and Teams channel bridges. |
| `services/policy-svc` | Label interning, permitted sets and flow checks for other repos. |
| `services/broker-svc` | Mints 5-minute, audience-bound task tokens per tool call; JWKS for MCP servers. KMS-signed on AWS. |
| `deploy/helm/conclave-core` | One chart, three Deployments from one image, a migration Job and default-deny network policy. |

## How the pieces fit

- **Epochs.** A space's scope is fixed for the life of an epoch. In private rooms any membership or entitlement change starts a new epoch, computed from who is there now. Division spaces declare their scope through an admission policy, so joins and leaves change nothing.
- **Label interning.** Every distinct `(all_of, any_of)` combination is stored once. Policy is evaluated per distinct label, once per epoch; stores filter by plain set membership on the permitted label IDs.
- **Personal groups.** Each person implicitly holds `user:<id>`, so systems with per-user ACLs express "readable by these people" as an ordinary `any_of` label.
- **Tasks.** A task is pinned to its epoch. A child task's scope can only narrow its parent's. Delivery posts to the room only when the room is still in the task's epoch; otherwise the result goes privately to the requester, who can re-run it.
- **Broker.** Checks the task is running and its epoch wasn't revoked, the tool is in the task's scope, and Cedar lets the requester use the tool. Every mint and denial is logged for the maze view.
- **Running agents.** `GET /v1/admin/runs` lists every run that goes on and `POST /v1/admin/runs/{id}/stop` ends one, for people with `runs.manage` (super and platform admins). The permission opens no room: the prompt is there only for someone who may read it in the room or oversees division rooms, and the room's name only for its members and those overseers. A stop ends the run in core whether or not its agent still reacts, tells the person who asked, and is kept in the audit trail (stream `run_stop`). `POST /v1/tasks/stopped` tells the agents which of their open workflows belong to a stopped run.
- **Work that Temporal looks after.** Core keeps every state change of an approval in stages (features, calculators), an answer check, a review grid and a monitor check, but no loops that watch over them. `GET /v1/supervised` lists what is open; the agents service keeps one workflow for each and calls `POST /v1/supervised/{kind}/{id}/tend` for the next step of a job. A new kind of job registers itself with `supervise(...)` in `tasks/supervised.py`. While Temporal is away these wait, and they catch up afterwards.
- **Agent questions.** A lead run that somebody started in the conversation can ask the people in its room one of nine kinds of question and wait up to 3 days. The `questions` folder says what a good question (`question_shapes.py`) and a good answer (`answers.py`) look like, and decides how each question ends, in one transaction: answered on the card, answered in a message, out of time, feature turned off, or the run ended. The card is a message of kind `question` and carries the labels of everything the run has read. A run may ask only if it was created with `can_ask`, so older apps, Teams, schedules and features never leave one waiting. An answer gives no permission: approvals are separate. Turn it off under Admin > Features ("Agent questions").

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
| `CONCLAVE_FIRST_SUPER_ADMIN` | unset | Id or sign-in name of the person who becomes super admin while nobody is one. Set it for a new firm; it is also the way back in if the last super admin leaves. Super admins make roles and give them to people under Admin > Access |
| `CONCLAVE_BROKER_KMS_KEY_ID` | unset | KMS key for signing; unset = local ES256 key file |
| `CONCLAVE_MCP_AUDIENCE_BASE` | `https://mcp.conclave.internal/` | Token audience prefix; audience = base + server |
| `CONCLAVE_PUBLIC_URL` | unset | Address people open Conclave at, for links in email and Teams |
| `CONCLAVE_BRIDGE_WEBHOOK_HOSTS` | Microsoft's webhook hosts | Where a room's channel may post. Comma list of hosts, `*.` for subdomains, each with an optional path prefix that pins one tenant: `acme.webhook.office.com/webhookb2/`. Empty = nowhere |
| `CONCLAVE_VAPID_PRIVATE_KEY`, `CONCLAVE_VAPID_SUBJECT` | unset | Browser push. See below |
| `CONCLAVE_PUSH_HOSTS` | unset | Extra push services besides those of Chrome, Edge, Firefox and Safari |
| `CONCLAVE_EMAIL_FROM`, `CONCLAVE_EMAIL_DOMAIN` | unset | Email sender, and the domains mail may go to |
| `CONCLAVE_NOTIFY_EMAIL` | unset | `ses` sends mail through Amazon SES with the pod's role |
| `CONCLAVE_SMTP_HOST`, `_PORT`, `_USER`, `_PASSWORD`, `_TLS` | unset, `587`, unset, unset, `starttls` | Or a mail relay. `_TLS` is `starttls`, `tls` or `none` |

## Notifications

Features call `notify()` (`session_svc/notifications/notify.py`) inside their transaction. Everything else follows from the row it writes: the list in the app, the badge, and a queued delivery to each place the person chose.

- **What leaves the app** is the short title, the kind and a link. A platform admin can allow the text itself per channel; even then it only goes out from division rooms and only when nothing in it is restricted. Access is checked again right before each send.
- **Delivery** is a queue in Postgres (`notification_delivery`). Rows are claimed with a lease, sent outside the transaction, and retried with growing pauses. Several replicas share the work.
- **Stop switch.** Pausing the platform's actions, or disabling `notifications`, holds everything back until it is lifted.
- **Teams** is spoken by `conclave-edge/services/chat-adapter`, which may only call `/v1/chat/*` here.
- **Morning brief.** A feature adds its own section with `@brief_section(name, title, order=)` in `session_svc/notifications/morning_brief/sections.py`.

A push key pair is made once per installation. Only the private half is configured:

```bash
uv run python -c "
import base64; from cryptography.hazmat.primitives.asymmetric import ec
k = ec.generate_private_key(ec.SECP256R1()).private_numbers().private_value.to_bytes(32, 'big')
print(base64.urlsafe_b64encode(k).rstrip(b'=').decode())"
```

Changing it later silently ends every browser's subscription; people have to switch push on again.

## Widgets

Each person has a board of widgets, their start page. The `widgets` folder keeps the recipes and the last answers. A refresh is
one task in the person's own workspace (`purpose = 'widget'`, scope `store1.query`, no model), so the broker, the read log
and the audit trail see it like any other read, but it isn't listed as a run and starts no workflow. An answer is stored with
its labels and shown only while its owner may read all of them. At most 40 widgets a person and 30 refreshes a minute.

## Required calculators

An approved shared calculator can be the firm's required way to work out named figures, such as "Net IRR"
(`calculator_def.required_for`). Adding a name needs an approved promotion request; a manager can take one out at once.

- Agents are told the rule in every mode. `POST /v1/tasks/{id}/calculators/check` tells the agents service which required
  figures a finished answer states without a matching run, and the answer goes back once.
- When the answer is posted, `calculators/house/answer_check.py` checks it again and adds `calculations` (what it rests on) and
  `house_figures` (what no calculator backs) to the message. The answer itself is never changed or held back.
- `calculation_run` keeps every run: inputs, which of them were example values, and results.

The check reads prose and stays quiet when unsure. It covers the text of an answer, not the files attached to it, and
figures that are numbers, not yes/no or dates.
