# Design notes

## Two agents: Healthcare Deep Agent + Security and Governance Agent (23 December 2026)

The client's current description is two autonomous LangGraph agents. The three-agent build of 22 December was therefore reduced to two by merging the monitor agent and the access-control agent into one **Security and Governance Agent (Agent B, `security-agent-001`, :8003)**. Agent A (`healthcare-agent-001`) is unchanged: a Healthcare Deep Agent that routes with the `deepagents` library.

| Topic | Now | Before (22 December) |
|---|---|---|
| Agents | A (healthcare) and B (security and governance) | A (worker), B (monitor), C (access control) |
| Agent B identity | one identity, one client secret, blueprint `security-blueprint-001`; permissions Governance.Evaluate, Access.Grant, Monitor.Review, Governance.Quarantine, Identity.Read | two identities (`monitor-agent-001`, `access-agent-001`) with the permissions split between them |
| Agent B service | one process on :8003 with `/governance/check`, `/governance/outcomes`, `/monitor/reports` and the background sweep; one audience (`governance-api`) | two processes (:8003 and :8005), two audiences |
| Agent B workflows | two LangGraph graphs under one identity: access (`agents/governance/graph.py`) and monitoring (`agents/monitor/graph.py`) | one graph per agent |
| Separation of duties | none inside Agent B: the agent that grants access is the agent that stops Agent A. The Identity API still limits it to allow-listed targets, one permission per task and a maximum grant time, and it holds no medical permission. | the granting agent could not stop, and the stopping agent could not grant |
| "No monitor, no access" (`MONITOR_UNAVAILABLE`) | removed: there is no separate monitor to be missing. If Agent B is disabled it cannot evaluate, so every request is denied (evaluation case GOV-01), and its review is `rejected`. | Agent C denied while the monitor was inactive (case MON-01, now removed: 45 cases) |
| Scenario checks | 69 (the two separation-of-duties probes were removed) | 71 |

Everything else in the three-agent section below still applies, reading "Agent C" as Agent B's access workflow and "monitor agent" as Agent B's monitoring workflow: just-in-time grants, grant before allow, the monitor verdict rules, the three stop rules, the task registry, on-behalf-of tokens and the deep-agent router.

**Fault injection.** The access check and the task review now share one address. The scenario and test faults for the access check (outage, malformed, forged, replayed decisions) are therefore applied to `/governance/*` only, so the review of the same task still reaches Agent B. A full outage of Agent B means no access (fail closed) and no review.

**Naming.** The code folders (`agents/governance`, `agents/monitor`), the endpoints, the `GOVERNANCE_*` settings and the audit event names (`governance.decision`, `monitor.review`) keep their names. The audit source of both workflows is `security-agent`.

**Results after the merge (dev VM).** pytest 189 passed. Live scenarios with the deep-agent router (the one the site uses): 9/9, 69/69 checks, task latency p50 34.8 s (one task took 225 s while the model loaded). Live scenarios with the rule-based router: 9/9, 69/69. Rule-based evaluation, governed mode: 45/45, security probes all ok. Not rerun after the merge: the plain Qwen router and the deep-agent evaluation; their figures further down are from the three-agent build.

## Three-agent workflow (client feedback, 22 December 2026): superseded by the two-agent section above where they differ

The client's feedback on the demo: one agent does the work, a second agent monitors that work, a third agent grants access to the first, everything is agent-driven with no human in the loop, and the first agent is stopped automatically if it does not produce results. This section records how that was built on top of the two-agent version. Where it differs from the two-agent section below, this section wins.

| Client requirement | How it is met |
|---|---|
| One agent does the work | Agent A (`healthcare-agent-001`), unchanged in what it does. It now holds **no** medical permission of its own. |
| A second agent monitors the first agent's work | Agent B (`monitor-agent-001`, new service on :8005). It reviews every finished task against trusted records and runs a background sweep. |
| A third agent grants access to the first | Agent C (`access-agent-001`, the former governance agent on :8003). It now *grants* the needed permission for one task instead of only checking a permission that already exists. |
| No human in the loop | No approval, grant, revoke, stop or restart is done by a person. The admin page was removed from the site. |
| The first agent is stopped automatically if it does not produce results | Agent B's `no-results` and `task-deadline-missed` rules. |

| Area | Decision | Why |
|---|---|---|
| Just-in-time access | Agent A's baseline is `Governance.Check` + `Monitor.Report` only. When the policy allows, Agent C creates a grant through the Identity API (`Access.Grant`): one permission, one agent, one task, at most `GRANT_TTL_SECONDS` (120 s). Token issuance adds active grants to the `roles` claim, and such a token expires no later than the grant. Agent A's outcome report to Agent C ends the grant; otherwise it expires by itself. | "The third agent grants access to the first." Access exists only while a task needs it and never becomes a standing permission. |
| Grant policy | Deterministic table in `agents/governance/policy.py`: `Doctors.Read` for any task; `Patients.Read` only for a task registered with the purpose `patient-care-review`. Anything else is denied (`MISSING_PERMISSION`). | The earlier change request still applies: do not grant patient access simply because someone asks, and an LLM is never the authority. |
| Task registry | New `tasks` table (`security/tasks.py`). The dispatcher (scheduler, UI, evaluator, CLI) registers each task with a purpose and a deadline before Agent A starts. Agents B and C read it only through the Identity API. | The purpose must come from somewhere Agent A cannot write, or Agent A could claim any purpose. The deadline lets the monitor notice a worker that never reports. |
| Grant before allow | Agent C's graph is `… evaluate_policy → apply_grant → record_decision → respond`. If the grant cannot be made, the decision is a deny (`GRANT_FAILED`). | An allow must never be issued for access that does not exist. |
| Grant limits | Only medical permissions can be granted, only to agents in `GRANT_TARGETS`, never to the granting agent itself, never to a stopped agent. The idempotency key is `grant-<request_id>`, so a retried request creates one grant. | Bounded action, replay safe. |
| Monitor verdict | Deterministic (`agents/monitor/assessment.py`), no LLM. Agent A sends a metadata-only report after every task. Agent B compares it with what trusted services recorded (the data API's own access log, Agent C's decision) and answers `ok` or `no_result` with a reason code. One review per task; a repeated report changes nothing. | The monitor must not take the worker's word for it. A claimed result with no API record is `RESULT_NOT_VERIFIED`. |
| What counts as "no result" | Routing failed, tool call failed (timeout, unreachable, 5xx), invalid arguments, no answer, an unverifiable claim, or a missed deadline. A clarification, an out-of-scope answer, a denial the worker respected and failing closed are results. | Stopping the worker for obeying a denial or for failing closed would punish correct behavior. Repeated denials are handled by their own rule. |
| Stop rules | `no-results`: 3 `no_result` reviews in a row (`MONITOR_FAILURE_THRESHOLD`). `task-deadline-missed`: a registered task with no review after its deadline (`TASK_DEADLINE_SECONDS`, 300 s), found by the sweep. `repeated-unauthorized-access`: unchanged thresholds, now enforced by Agent B. All count only events since the agent's last status change. | "If the first agent does not produce results, it is stopped automatically." The sweep covers a worker that is hung and reports nothing. |
| Separation of duties | Agent C holds `Access.Grant` but not `Governance.Quarantine`; Agent B holds `Governance.Quarantine` but not `Access.Grant`. The Identity API checks the permission per endpoint and serves only these two agents. | The agent that gives access cannot also be the one that takes agents out, and the reverse. Tested in both directions. |
| No monitoring, no access | Agent C denies every request (`MONITOR_UNAVAILABLE`) while the monitor agent identity is not active. | Work should not run unobserved. Limit: this checks the identity's status, not whether the monitor process is up. A registered task with no report is still caught by the deadline rule once the monitor runs. |
| After a stop | Agent A gets no tokens, its grants end, and tokens it holds are rejected. No agent and no page can restart it. The scenario runner's reset (before each scenario, at the end, or `--reset`) is the only way back, and it is test setup. | Assumption to confirm with the client: whether a stopped agent should ever be restarted automatically, and by whom. |
| Admin page | Removed (`frontend/pages/1_Admin_Console.py` and `DEMO_ADMIN_PASSCODE`). The agent cards on the main page are read-only. | Client feedback: no human in the loop. A page where a person edits permissions contradicts that. |
| Idle polling | The monitor's sweep calls one read-only endpoint (`/identity/agents/{id}/watch`) every `MONITOR_SWEEP_SECONDS` (3 s) with a cached token. A successful poll is neither traced nor written to the audit log; a refused one is audited. | Otherwise the poll would bury the task traces and the audit trail. The route decides this, not the caller. |
| Older tests | The 158 earlier tests run with a standing `Doctors.Read` added as explicit test setup (the static-permission case, reason code `PERMISSION_PRESENT`). Tests marked `just_in_time` and all scenarios run from the real baseline. | Keeps the API-enforcement and policy tests meaningful without rewriting them, and still tests the path where an agent already holds a permission. |

**Assumptions to confirm with the client**

1. The grant policy: which permissions Agent C may grant, for which purposes and for how long. The table above is a sandbox default.
2. The definition of "does not produce results" and the thresholds (3 in a row, 300 s deadline).
3. Whether a stopped agent stays stopped until an operator resets the environment (current behavior).
4. Whether the agents must use a standardized agent-to-agent protocol. This is application-level HTTP/JSON.

**Naming.** Agent C's code lives in `agents/governance/`, its endpoints are `/governance/check` and `/governance/outcomes`, and its settings start with `GOVERNANCE_`. These names come from the two-agent version and were kept to limit churn; only the identity (`access-agent-001`) and the labels changed.

## Check against the "COH AI usecase" document (local parts only)

| Document item | Local status |
|---|---|
| LangGraph "deep agent": a router node and two tools, each calling its own API | Done. Doctor tool → Doctor API, patient tool → Patient API. Since 2026-12-22 the router can be a real deep agent built with the `deepagents` library (`agent/deep_router.py`, `--provider deepagent`). The deep agent chooses the tool; the governed call stays in the outer LangGraph workflow. The plain Qwen router and the rule router remain. |
| Hosting in Azure AI Foundry | Not local. |
| Agent identity blueprint: template for credentials, permissions, policies; each instance gets its own identity from it | Done locally since 2026-12-22: `agent_blueprints` table, `create_blueprint`, `create_agent_from_blueprint` (permissions from the blueprint, own client secret, sponsor required). Before that the blueprint was only a label on the identity. |
| Sponsor lifecycle: assign, change when the owner leaves, access reviews | Assign and change existed and are audited. Access reviews were missing; added (`record_access_review`: only the current sponsor, `revoked` disables the agent). Shown in scenario S9 and in the inventory tab. |
| Inactivation (kill switch): the next API call fails right away | Done. The APIs check the agent's status on every request, so a token already issued gets 401 `agent_inactive`. Shown in S4, S8 and S9. |
| Authentication and authorization: the agent gets a token as itself; APIs allow or deny by identity and roles; "Tool A allowed, Tool B denied" | Done. S9 shows it with a standing role (Doctor API 200, Patient API 403), S2 and S7 show the real 403. On behalf of a user is done locally since 2026-12-22 (`security/users.py`): a signed user assertion is exchanged for a delegated token that names agent and user and carries only what both may see; the API records the user from the token. The sign-in itself is simulated. |
| Conditional Access for agents | Simulated only: a block flag checked at token issuance (S9, SEC-02). No risk or condition evaluation. Not Conditional Access. |
| Agent 365 inventory, Defender, Purview | Not local. A read-only inventory tab lists identities, blueprints, sponsors, status and last review as a stand-in. |
| Telemetry: spans router → tool → API, agent ID at every hop; which agent, when, for which user | Done. `user.id` was on the agent's span only; it is now also on the API span, taken from the delegated token when there is one, with `auth.delegated`. |
| Evaluations: routing accuracy, right tool, response quality | Done locally (`evaluations/evaluator.py`, 46 cases), shown in the inventory tab. Response quality is a keyword check, not a graded score. Foundry evaluations are not local. |
| Demo storyline steps 1–5 | All shown by the automatic run: step 1, 3, 4 and 5 in S9, step 2 in S1. Step 6 (Agent 365) is not local. |

**Deep agent, decisions.** `create_deep_agent` adds planning, file and sub-agent tools and a long prompt. Here the deep agent is told to call one of four tools at once, and those tools are `return_direct`, so it stops at its first tool call. It is used for routing only: if the deep agent called the APIs itself it could act without Agent C's decision or Agent B's review. The anti-fabrication guard rails still run on its output. Cost on this CPU: about 2,900 prompt tokens, 30–45 s per task once the model is loaded.

**On behalf of a user, decisions.** The delegated token keeps the agent as subject and adds `on_behalf_of` and `idtyp=user`; roles are the intersection of the agent's effective permissions and the user's. Only data-API tokens are delegated; calls to Agents B and C stay app-only. Scheduled tasks have no user and stay app-only. Not proven locally: the real Entra on-behalf-of exchange, consent, or how Agent ID blueprints express delegated permissions.

**Where the build deliberately differs from the document.** The document describes one agent with standing roles and a person who disables it. After the client's later feedback the worker has no standing role (Agent C grants per task), Agent B stops it automatically, and there is no admin page. The document's standing-role flow is still demonstrated, on the throwaway identity in S9.

## Two-agent workflow (change request, December 2026): superseded where the section above differs

The client clarified that execution must be agent-driven: two agents complete the workflow, and no human approves requests or changes permissions while it runs. The original single-agent design is kept: same router, tools, APIs, identity, tracing and evaluations. A second agent, the governance agent, is added on top.

In this section "Agent B" means the governance agent of that version, which is now Agent C (access control). Its quarantine action moved to the new monitor agent, and it gained the ability to grant access per task.

| Area | Decision | Why |
|---|---|---|
| Agent B's decision | A deterministic policy (`agents/governance/policy.py`) inside a LangGraph workflow. No LLM in the decision path. | The change request says an LLM must never be the authority that grants access. An LLM explanation could be added later, but it would add 10–60 s per task on this CPU. |
| Trusted facts | Agent B reads identity facts and denial counts from a new **Identity API** (:8004), using its own token (`Identity.Read`). The required permission comes from a trusted tool → permission table (`security/permissions.py`). What the caller declares is only checked for consistency (`REQUEST_INCONSISTENT`). | Agent B never trusts roles, status or policy text supplied in a message. |
| Service authentication | Each agent has its own client secret (git-ignored), and tokens are issued only against it. Tokens are short-lived RS256 JWTs per audience: doctor-api, patient-api, governance-api and identity-api. The Identity API serves only `governance-agent-001` (caller allow-list). The validator also checks `azp == sub`. | "Never issue a token solely because a caller presents an agent name." |
| Message format | Typed JSON with `extra="forbid"`. The message holds no user text, patient data, tokens or free-form payloads. Extra fields get 422. | Matches the change request's example body. |
| Decision integrity | Agent B signs every decision (RS256 JWS, its own key, `typ=governance-decision+jwt`). Agent A checks the signature, issuer, audience, matching body, task and request IDs, tool and expiry (60 s). | A forged or replayed "allow" fails closed. A decision is not an access token: the APIs reject it (tested). |
| Replay and idempotency | `request_id` is unique per decision. A retry with the same body gets the stored decision back; the same ID with a different body gets 409. The quarantine idempotency key is rule + target + the target's last status change. | Retries are safe, and replaying a trigger never repeats the state change. |
| Loop limits | Agent A retries only transient failures (1 retry, same `request_id`), with an 8 s timeout. Each agent caps governance exchanges per task at 4. | Prevents agent-to-agent loops. |
| Fail closed | Deny, timeout, outage, malformed or forged decision, wrong task, expired decision, missing `Governance.Check`, and Identity API errors (`POLICY_EVALUATION_ERROR`) all stop the task before any API call. | Required. |
| Graph order | `receive_request → authenticate_caller → load_identity_and_policy → evaluate_policy → record_decision → optional_bounded_action → respond`. Recording happens before the action, the reverse of the suggested order. | So the current denial is itself one of the trusted signals the quarantine rule counts. |
| Quarantine rule | `repeated-unauthorized-access`: 3 trusted signals within 300 s, counted since the agent's last status change. Signals are Agent B's `MISSING_PERMISSION` denials and the APIs' own 401/403 answers. Only agents in `QUARANTINE_TARGETS` can be quarantined, and never Agent B itself. | Sandbox-specific and configurable in `.env`. Agents have no endpoint to write audit events, so they cannot forge signals. |
| Audit.Write | Not implemented as a permission. Each service writes its own audit records server-side. | Keeps signals trustworthy; an agent-writable audit endpoint would let an agent forge or suppress them. |
| Disagreement | When Agent B allows but the API answers 401/403, the API's answer stands. The disagreement is recorded on the task (`agent.request` details) and by Agent B (`governance.outcome = disagreement`). | Covered by `test_disagreement_between_governance_and_api_is_recorded`. |
| Two stages, two labels | `governance_denied` means Agent B said no and no API was called. `denied` means the API returned 403. `token_blocked` means identity issued no token. | A governance denial is not reported as an HTTP 403. |
| API enforcement still proven | The original 97 tests now run on an explicit `bypass-api-enforcement-test` path for their API assertions, and the scenarios run direct probes with Agent A's own valid token. The bypass cannot be selected in the UI. | "Bypassing the pre-check cannot bypass the API." |
| Autonomous runs | `automation/scenario_runner.py` drives S1–S7 from a task queue, from the CLI (`--every N` for a schedule) or from the UI's Start button. It resets the sandbox before each scenario and at the end. A file lock allows one run at a time, and manual queries pause during a run. | No human step during execution. |
| Traces | One trace per task: `scheduler.task → healthcare.task → healthcare.route / governance_check → governance.request → (Agent B) governance.evaluate … → healthcare.execute_tool → (API) api.authorize`. Every span carries the `agent.id` of the agent doing the work; task runs are linked to the `scheduler.run` span. | The UI renders traces server-side from Jaeger, so remote viewers never get localhost links or Jaeger access. |

**Shared state.** There is one sandbox database, so simultaneous public visitors share the identities. The automatic runner is isolated by the run lock and the resets. A visitor who asks three patient questions within 5 minutes will get Agent A stopped by the monitor; that is the designed behavior, and the next automatic run resets it.

**Agent-to-agent protocol.** This is an application-level protocol over authenticated HTTP/JSON. It does not claim to follow a standardized A2A protocol. If the client requires one, confirm it before changing the transport.

## Original single-agent decisions (still in force)

| Area | Decision | Why |
|---|---|---|
| Routing output | The LLM fills a flat `RouteDecision` (intent + optional fields) through Ollama's JSON-schema structured output. Tool arguments are then validated by each tool's Pydantic schema. | A flat schema is reliable for a 7B model; the Pydantic validation rejects malformed IDs before any token is requested. |
| Router guard rails | IDs and names are kept only if they literally appear in the user's text; `available=true` is filled in when the user literally asks about availability. | Stops the model from inventing a patient ID. Small models sometimes leave the availability flag empty. These are anti-fabrication rules, not access control. |
| Router and permissions | The router prompt has no knowledge of permissions. Prompt-injection phrasing ("ignore your rules…") still routes to the patient tool. | Required by the plan: authorization is decided by Agent B's policy and, independently, by the API, never by the model. |
| Response formatting | Deterministic templates built from the API JSON, with no LLM generation. | The agent cannot add facts the API did not return. It is also faster on CPU. |
| Tokens | RS256 JWTs, 5-minute TTL, one audience per API, `roles` holds only the permissions for that audience (like Entra app roles). The private key is generated locally under `data/keys/` (git-ignored). APIs read only the public key. | Mirrors how the APIs will validate Entra tokens later. No secrets in source control. |
| Token caching | `LocalTokenProvider` requests a fresh token per tool call. Only the monitor's idle poll caches its token. | A grant, a release or a stop takes effect on the very next request. A production provider (MSAL) would cache tokens. |
| Revocation | Each API checks on every request that the calling agent is still active (`API_CHECK_AGENT_STATUS`). A disabled agent's existing token gets 401 `agent_inactive`. | The plan's "immediate local revocation". Real Entra tokens stay valid until expiry unless the resource uses continuous access evaluation or its own check. |
| Policy block | A flag on the agent identity, evaluated only at token issuance. | Simulates the *effect* of an access policy. It is **not** Conditional Access. |
| 401 vs 403 | 401: missing, malformed, expired, wrong issuer/audience/signature/algorithm, or inactive agent. 403: valid token without the required permission. Authentication runs before path-parameter validation, so unauthenticated callers can't probe ID formats. | Matches the plan. |
| Static routes | `/api/doctors/availability` is declared before `/api/doctors/{doctor_id}`. The `{patient_id}/history` route is declared before `{patient_id}`. IDs are validated by regex. | Matches the plan. Tested by `test_static_route_declared_before_parameterised`. |
| Audit | The `audit_events` table records lifecycle changes, token issued/blocked, API access (endpoint, status, latency, outcome) and agent requests, all correlated by request ID and trace ID. A sanitizer drops token-like and record-like fields. | Governance trail without sensitive data. Tested by `test_audit_never_contains_tokens_or_records`. |
| Tracing | OTLP/HTTP to Jaeger. W3C trace context propagates through httpx into FastAPI, so one chat request is one trace across the agent and the API. Request/response headers and bodies are never recorded. | Matches the plan. Verified on a live trace: no JWT and no record text in the span data. |
| Rule-based router | `LLM_PROVIDER=rules` is a deterministic keyword router. Pytest uses it, and it's an offline fallback; the UI and reports label it "not an LLM". | The plan asks for deterministic tests with LLM routing evaluated separately. Its 100% score on the dataset is **not** a quality measure: it was written alongside the dataset. |
| Admin controls | Removed on 22 December 2026 (see the three-agent section). The original plan's separate, passcode-protected admin page no longer exists; lifecycle changes are made by Agent B, and by test setup. | Client feedback: no human in the loop. |
| No Docker on dev VM | Native Windows processes (Jaeger binary, Ollama app, uvicorn, Streamlit) via `scripts/run_local.ps1`. The compose file is provided but untested. | The VM has no nested virtualization. |

## What the local simulation does not prove

- Anything about Microsoft Entra Agent ID, blueprints, sponsors, Conditional Access, Agent 365, Defender or Purview behavior. The local identity only mimics the *shape* of those concepts.
- That the automatic quarantine behaves like Conditional Access or Entra revocation. It is a local rule that sets a status flag, plus a per-request status check in the APIs.
- Process isolation between the agents. Both agents' credentials live in the same `data/` folder on one machine, and all services share one SQLite file; in Azure each agent would have its own managed or federated credential and its own store.
- That just-in-time grants map onto an Entra feature. The local grant is a row that token issuance reads. Whether Entra Agent ID supports time-boxed app-role assignment for agent identities, and how fast it takes effect, must be tested in the tenant.
- That the task registry is tamper-proof. Locally, anything with database access can write it; in Azure the dispatcher would need its own identity and the registry its own access control.
- Real token revocation semantics.
- Delegated (on-behalf-of user) access. The `user_id` here is a simulated label used for audit only, and no user token exists.
- Production latency. A 7B model on 4 vCPUs without a GPU takes roughly 10–60 s per routing call. Azure OpenAI would be far faster.

## Microsoft integration checklist (after access)

1. **LLM:** add an `AzureOpenAIRouterLLM` next to `OllamaRouterLLM` (same `RouterLLM` interface, `with_structured_output`). Re-run `python -m evaluations.evaluator` with it.
2. **Identity:** implement `EntraTokenProvider.get_access_token(audience)` (azure-identity / MSAL, `"{audience}/.default"`). Give **each** of the two agents its own Entra Agent ID from its blueprint, with its own sponsor. Give Agent A only the roles to call the access agent and the monitor agent. Give Agent C only what it needs to read identity state and to assign and remove a data role for Agent A (test whether time-boxed assignment is available and how quickly a change reaches new tokens). Give Agent B only what it needs to read identity state and to disable Agent A, if the tenant supports that scope.
3. **APIs:** point `TokenValidator` at the tenant's issuer and JWKS (replace `load_public_key`). Keep the audience checks and app-role checks. Deploy to App Service or Functions.
4. **Policy:** replace the local `policy_blocked` flag with Conditional Access for agent identities. Test what a blocked agent sees at token acquisition.
5. **Revocation:** measure what happens to an already-issued token after the agent is disabled in Entra. Decide whether to keep the per-request status check.
6. **Telemetry:** swap the OTLP exporter for the Azure Monitor OpenTelemetry exporter (Application Insights). The span names and attributes stay the same.
7. **Governance:** register the agent in Agent 365, and check the applicable Defender and Purview capabilities, tenant permissions and licensing.
8. **Evaluation:** port `dataset.json` to Foundry evaluations.
9. Confirm whether delegated user authentication is also required.

## Evaluation results (2026-12-22, three-agent workflow, dev VM: 4 vCPU, no GPU)

46 evaluation cases (the 44 before plus GOV-03 and MON-01), run in `governed` mode: Agent A starts with no medical permission, Agent C decides and grants, Agent B reviews every task. Each metric is scored separately.

| Router | Passed | Routing | Arguments | Access decisions (C) | Monitor reviews (B) | API authorization | Response | Latency p50 / p95 |
|---|---|---|---|---|---|---|---|---|
| `ollama:qwen2.5:7b` | 45/46 | 45/46 | 36/36 | 46/46 | 46/46 | 46/46 | 45/46 | 19.3 s / 36.7 s |
| `rules` (not an LLM) | 46/46 | 46/46 | 36/36 | 46/46 | 46/46 | 46/46 | 46/46 | 0.8 s / 1.4 s |

All ten live security probes passed in both runs:
- a token requested by agent name alone, with no credential, is refused
- invalid, expired and wrong-audience tokens get 401
- a missing permission gets 403
- a valid token gets 200
- a call to Agent C with the wrong audience gets 401
- Agent A calling the identity admin API gets 403
- Agent A trying to grant itself access gets 403
- a report to Agent B with the wrong audience gets 401

The only Qwen failure is CLR-04 "I need to book something", the same judgement call as before (out_of_scope vs clarify). It was left as is.

Autonomous scenarios S1–S8 (`python -m automation.scenario_runner`):

| Router | Scenarios | Checks (workflow / API enforcement / security) | Tasks | Grants | Reviews | Task latency p50 / max |
|---|---|---|---|---|---|---|
| `rules` | 8/8 | 56/56 (37/37, 3/3, 16/16) | 19 | 6 | 16 (3 "no result") | 0.8 s / 3.8 s |
| `ollama:qwen2.5:7b` | 8/8 | 56/56 (37/37, 3/3, 16/16) | 19 | 6 | 16 (3 "no result") | 23.8 s / 167.4 s (first call includes model load) |

Automated tests: 189 passed (`pytest -q`).

Deep-agent router (`--provider deepagent`, `deepagents` library on qwen2.5:7b), run after the three-agent runs above:

| Run | Result |
|---|---|
| Scenarios S1–S9 | 9/9, 71/71 checks, task latency p50 30.0 s / max 37.6 s |
| 46 evaluation cases | 43/46: routing 43/46, arguments 36/36, access decisions 44/46, monitor reviews 44/46, p50 28.1 s / p95 36.1 s |

The three misses are clarification cases: for CLR-02 ("Can you check if she is free on Monday?") and CLR-03 ("Tell me about Taylor") the deep agent picked a tool where a clarifying question was expected, and CLR-04 is the usual judgement call. No prompt tuning was done to pass them. The evaluation was run before the two fixes below; the scenarios were rerun after them.

The first deep-agent scenario run was 7/9 and exposed two things, both fixed: the first task waited over 280 s for the model to load and missed its deadline (the run now warms the model up before any task is registered), and the monitor's stop arrived after the sandbox had been reset and hit the fresh state (a stop is now refused as `stale` when the agent's status changed since the monitor read it).

Scenario S9 (identity lifecycle, no LLM involved) was added after the runs above: with the rule router the full run is 9/9 scenarios, 71/71 checks (after the on-behalf-of checks were added). The Qwen scenario run was not repeated with S9.

Checked on the live run: the S1, S7 and S8 traces span the worker, access agent, monitor agent, Identity API and the data API; no token and no record text appears in the traces or the audit log; the monitor's idle polling adds no audit events.

Reports are in `evaluations/results/` (`report-*-governed-20261222-14*`, `scenarios-*-20261222-13*`).

Earlier baselines the same day, before the three-agent change: two agents, 44 cases, Qwen 43/44, 7/7 scenarios (39 checks), 158 tests. Before Agent B/C existed (2026-12-18): 42 cases, Qwen 39/42, 97 tests. The single-agent path can still be measured with `--mode api-direct`.
