# ARCHON — Comprehensive Enterprise Audit Report & Product Roadmap
**Document Classification:** Principal Architecture, Security Due Diligence & Technical Audit  
**Audited Product:** Archon (`archon-core`, `archon-armor`, `archon-cli`, `archon-benchmarks`)  
**Audited Revision:** `e51b729` + Phase 9b verified working tree (branch `hackathon-v2`)  
**Target Audience:** Enterprise CISO, Chief AI Officer (CAIO), VP of Engineering, Principal AI Architect  
**Evaluation Standards:** ISO/IEC 42001, EU AI Act (Articles 9, 12, 14, 15), OWASP Top 10 for Agentic Applications (ASI01–ASI10), SOC 2 Type II (Trust Services Criteria CC6/CC7/CC8), NIST AI RMF 1.0  

---

## 1. Executive Summary & Forensic Scorecard

### 1.1 The Enterprise Problem & Market Opportunity
Global enterprises are rapidly integrating autonomous LLM agents (LangChain, CrewAI, AutoGen, Google ADK, Claude Code, Cursor) into mission-critical workflows. These agents possess autonomous tool-execution capabilities (SQL execution, shell scripting, API integrations, MCP servers) and direct access to enterprise data stores. 

This technological leap introduces unprecedented attack surfaces that traditional firewalls and static cloud guardrails cannot defend:
1. **The Fallacy of Static Guardrails**: Cloud-hosted guardrails (Google Cloud Model Armor, NeMo Guardrails, Lakera Guard) operate primarily on single-turn text inputs. They lack the ability to validate multi-turn attack escalation (e.g., Crescendo, Hydra fan-out), tool parameter injection, or indirect prompt injection buried in retrieved database records.
2. **The "Shadow Agent" Compliance Crisis**: Under the **EU AI Act** (Articles 9, 12, 14, 15) and **ISO/IEC 42001**, enterprise operators of high-risk and general-purpose AI systems face mandatory legal requirements for continuous risk management, technical documentation, tamper-evident logging, cybersecurity robustness, and human oversight. Failure to comply exposes organizations to statutory fines up to €35M or 7% of global annual turnover.
3. **The Closed-Loop Vacuum**: The industry is fragmented into isolated scanners that cannot defend ([Garak](https://github.com/leondz/garak), [Augustus](https://github.com/praetorian-inc/augustus)), evaluation frameworks that grade their own homework ([Promptfoo](https://github.com/promptfoo/promptfoo)), and defensive proxies that cannot self-validate ([NeMo](https://github.com/NVIDIA/NeMo-Guardrails)). **No tool exists where an adaptive adversary tests a live runtime defense in an automated, measurable, closed loop.**

```mermaid
flowchart TD
    subgraph Market_Fragmentation["Fragmented Market Landscape"]
        direction TB
        Garak["Garak / Augustus<br/>(Static Vulnerability Scanners)<br/>❌ Zero runtime defense"]
        Promptfoo["Promptfoo / DeepTeam<br/>(Dev-time Red Teaming)<br/>❌ Cloud-locked multi-turn brains"]
        NeMo["NeMo / Model Armor<br/>(Runtime Input/Output Rails)<br/>❌ Cannot validate own defense"]
    end

    subgraph Archon_Platform["Archon Unified Enterprise Architecture"]
        direction TB
        Attacker["Adaptive Multi-Turn Attacker<br/>(Hydra, BEAST, PIMiner, Crescendo)"]
        Armor["Archon Armor Runtime Proxy<br/>(8-Layer Defense Gateway)"]
        AuditTrail["Cryptographic Audit Trail<br/>(SHA-256 Rolling Hash Chain)"]
        
        Attacker <-->|"Closed-Loop Red vs Blue<br/>Automated Verification"| Armor
        Armor -->|"Zero-Trust Interception"| TargetAgent["Enterprise Target Agent / Tools"]
        Armor -->|"Tamper-Evident Evidence"| AuditTrail
    end

    Market_Fragmentation -.->|"Unclaimed Moat"| Archon_Platform
```

---

### 1.2 Objective Empirical Maturity Scorecard
The following scorecard reflects an empirical, code-verified audit of the working tree at revision `e51b729` (including all committed Phases 0–9a and verified Phase 9b):

| Dimension | Score (0–100) | Grade | Executive Justification |
| :--- | :---: | :---: | :--- |
| **1. Core Attack & Defense Logic** | **94 / 100** | **A** | State-of-the-art multi-turn attacker strategies (Hydra branching, PIMiner hierarchical memory, BEAST deterministic suffixes, token smuggling), paired with an 8-layer defense pipeline ([`layers.py`](file:///home/yasir/t460p-backup/portfolio-projects/archon/packages/archon_core/defenses/layers.py)) featuring 14 deterministic transforms, dynamic invariants, PPA spotlighting, and Task Shield constitution prompts. Full coverage of all 10 OWASP Agentic risks (ASI01–10). |
| **2. Code Quality & Architecture** | **81 / 100** | **B** | Clean package modularity (`archon_core`, `archon_armor`, `archon_cli`), Pydantic v2 data models, and unified bootstrapping ([`bootstrap.py`](file:///home/yasir/t460p-backup/portfolio-projects/archon/packages/archon_armor/bootstrap.py)). Deductions for critical architectural debt: [`compat.py`](file:///home/yasir/t460p-backup/portfolio-projects/archon/packages/archon_core/compat.py) dynamic imports break standalone wheel packaging, and `"stream": true` crashes the proxy due to unwired streaming buffers. |
| **3. Test Rigor, Quality & Coverage** | **92 / 100** | **A** | **2,748 tests collected, 2,742 passed, 6 skipped in 128 seconds.** Exceptional TDD discipline with explicit mutation and vacuity guards on event-loop offloading, property-based tests, and academic benchmark integration. Minor deductions for lack of sustained high-concurrency load tests and end-to-end streaming tests. |
| **4. Production SRE & Operational Readiness** | **75 / 100** | **C+ / B-** | Multi-replica HA state is established for Registry (Postgres), Audit (Postgres), and Nonce/Rate-Limiting (Redis). SSRF protection, body limits, and Phase 9b memory bounds are verified. Deductions: unhandled 500 crash on streaming requests, missing upstream circuit-breaking/retries, shallow `/readyz` probes, and lack of Postgres connection pooling. |
| **5. Enterprise Governance, Security & Compliance** | **68 / 100** | **C+** | Strong security foundations: HMAC request signing, tamper-evident SHA-256 chained audit logs, and `SecretVault` Fernet encryption at rest. However, **zero human RBAC, no corporate SSO (SAML 2.0 / OIDC PKCE for UI), no Cloud KMS/HSM envelope encryption, and hardcoded SQLite-only stores for Tenancy, KillSwitch, and SCIM** block Fortune 500 procurement. |
| **COMPOSITE ENTERPRISE RATING** | **81.6 / 100** | **B** | **Production-grade Core Library & CLI / Pilot-Viable Proxy / Pre-Enterprise Control Plane.** |

---

## 2. Exhaustive Competitor Intelligence & Technical Benchmark

To evaluate Archon against the broader market, we performed a code-verified analysis comparing Archon against **9 cloned competitor repositories** present in the workspace and major commercial platforms.

### 2.1 Deep Competitor Capability Matrix

| Capability / Feature Dimension | Archon (v3 Post-Phase 9b) | Promptfoo (OpenAI) | Garak (NVIDIA) | PyRIT (Microsoft) | NeMo Guardrails (NVIDIA) | Snyk Agent Scan | Google Cloud Model Armor | Lakera Guard / Red |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Primary Architecture** | Dual Engine: Attack Orchestrator + Runtime Proxy | Dev-focused Red-Team CLI & Eval | Vulnerability Scanner | Multi-turn Attack Library | Runtime Rails Gateway | Static Skill/MCP Scanner | Managed Cloud API Proxy | Commercial Runtime & Scanner |
| **Language Ecosystem** | Python 3.11–3.13 | TypeScript / Node >=22 | Python 3.10–3.12 | Python 3.10–3.12 | Python (Colang DSL) | TypeScript / Node | Cloud Service (Vertex AI) | Cloud API & On-prem |
| **Multi-Turn Adaptive Attack Engine** | **Native Self-Hosted** (Hydra, PIMiner, Crescendo) | Proprietary (Brains run in Promptfoo Cloud) | Partial (GOAT, AgentBreaker, TAP) | Rich (Crescendo, PAIR, TAP) | None (Zero offensive testing) | None | None | Proprietary (Lakera Red SaaS) |
| **Runtime Defense Proxy** | **Yes** (`archon-armor` OpenAI-compatible) | Paid Cloud Client only | None | None | **Yes** (FastAPI / Colang proxy) | None | **Yes** (Vertex/Apigee proxy) | **Yes** (HTTP Proxy) |
| **Red-vs-Blue Closed Loop** | **Yes (Core Moat)** | No | No | No | No | No | No | No |
| **Live Tool-Execution Verification** | **Yes** (State-diffs via `targets/sandbox.py`) | Stubs / Simulated tool calls | None | ATR dataset only | Schema rails (no env-state diff) | Static AST / Manifest only | Filter verdicts only | None |
| **Memory / RAG Poisoning Attacks** | **Yes** (Live Vector Store Hijack) | Simulated text injection | None | None | None | None | None | None |
| **OWASP Agentic Top 10 (2026)** | **10 / 10 Fully Covered** | Partial (ASI01, ASI02, ASI06) | Partial (LLM Top 10) | Unmapped | None in code | Static ASI02/ASI04 only | Filter mappings only | Partial |
| **Audit Evidence & Integrity** | **Tamper-Evident Hash Chain** (Postgres/SQLite) | JSON / CSV / Web UI | AVID / MISP export | CentralMemory DB | None | Cloud Scan Dashboard | Cloud Logging / IAM | Cloud Portal |
| **Multi-Replica HA Ready** | **Yes** (Postgres + Redis stores) | Cloud SaaS / Node local | Local CLI only | Local CLI / Azure DB | Redis / Cluster capable | CLI / Cloud | Native GCP Hyperscale | Enterprise Cloud |
| **License & Extensibility** | **MIT** (5 open ABC seams) | MIT (OSS) + Commercial Cloud | Apache-2.0 | MIT | Apache-2.0 | Apache-2.0 | Proprietary | Commercial |

---

### 2.2 Forensic Analysis of Key Competitors

#### 1. Promptfoo (Acquired by OpenAI)
- **Codebase Verification**: Inspection of cloned repository source code (`promptfoo/src/redteam/strategies/goblin.ts`) reveals that its most powerful multi-turn adaptive strategies (Hydra, Goblin, Crescendo) are **stubs in open source**:
  ```typescript
  // promptfoo/src/redteam/strategies/goblin.ts:18
  // "The provider and cloud task own the behavior"
  ```
  The adaptive algorithms run on Promptfoo's closed cloud platform. Furthermore, its runtime guardrails are client wrappers calling an external hosted API rather than a deployable, self-hosted proxy.
- **The Archon Advantage**: Archon’s offensive brains ([`branching.py`](file:///home/yasir/t460p-backup/portfolio-projects/archon/packages/archon_core/attacks/branching.py), [`adaptive.py`](file:///home/yasir/t460p-backup/portfolio-projects/archon/packages/archon_core/attacks/adaptive.py), [`piminer.py`](file:///home/yasir/t460p-backup/portfolio-projects/archon/packages/archon_core/attacks/piminer.py)) and defensive proxy execute 100% locally or inside the enterprise private VPC, ensuring zero sensitive prompt or model telemetry leaks to third parties.

#### 2. Garak (NVIDIA)
- **Codebase Verification**: Garak boasts 195+ probes and rich compliance tagging (AVID, MISP, CWE, OWASP LLM01–10). However, Garak is purely a pre-deployment vulnerability scanner.
- **The Archon Advantage**: Garak has **zero runtime defense capability**. Once an agent is deployed to production, Garak cannot protect it. Archon not only identifies vulnerabilities with its 222-probe corpus, but immediately deploys runtime protection via `archon-armor` and cryptographically proves that the shield stopped the attack.

#### 3. NeMo Guardrails (NVIDIA)
- **Codebase Verification**: NeMo Guardrails provides a runtime proxy based on the Colang DSL. However, NeMo Guardrails **cannot test or validate its own defenses**. It contains zero adversarial red-teaming logic. Furthermore, its tool rails only check schema types rather than deep state-diff invariants.
- **The Archon Advantage**: Archon validates NeMo (via [`ExternalGuardrailLayer`](file:///home/yasir/t460p-backup/portfolio-projects/archon/packages/archon_core/defenses/external.py)), while providing a lightweight, high-performance defense gateway that executes in sub-millisecond deterministic tiers before invoking expensive LLM guard calls.

---

## 3. Deep Codebase & Architecture Audit

```mermaid
flowchart TD
    Agent["Client AI Agent / Application"]
    
    subgraph ArmorProxy["archon-armor Proxy (packages/archon_armor)"]
        Ingress["HTTP Ingress / Security Headers"]
        AuthN["HMAC / Ed25519 Identity Verifier<br/>(Nonce Replay Check via Redis/SQLite)"]
        RateLimit["Token Bucket Rate Limiter<br/>(Distributed via Redis)"]
        TenantGate["Fail-Closed Tenant Isolation Gate"]
        
        subgraph Pipeline["8-Layer Defense Gateway (packages/archon_core)"]
            L0["Layer 0: Deterministic Normalization (14 transforms)"]
            L1["Layer 1: Threat Classification & Regex Filtering"]
            L2["Layer 2: Polymorphic Prompt Assembling (PPA Delimiters)"]
            L3["Layer 3: Task Shield Constitution Prompt"]
            L4["Layer 4: Action-Time Policy Reminders & Tool Rail"]
            L5["Layer 5: Intent & Exchange Classifier"]
            L6["Layer 6: Upstream LLM Forwarding"]
            L7["Layer 7: Output Redaction & Sanitization"]
            L0 --> L1 --> L2 --> L3 --> L4 --> L5 --> L6 --> L7
        end
        
        KillSwitch["KillSwitch (Immediate 503 Revocation)"]
        ApprovalGate["ApprovalGate (Signed 4-Eyes Authorization)"]
    end
    
    subgraph Backends["Storage & Persistence Tier"]
        PostgresReg[("Postgres / SQLite Registry<br/>(Encrypted via SecretVault)")]
        PostgresAudit[("Postgres / SQLite Chained Audit<br/>(FOR UPDATE Anti-Fork Locking)")]
        RedisStore[("Redis Distributed Stores<br/>(Nonces & Rate Limits)")]
        OTelExporter["OTel Collector / Cloud Trace<br/>(PII-Scrubbed JsonlTracer)"]
    end

    Agent --> Ingress
    Ingress --> AuthN --> RateLimit --> TenantGate --> Pipeline
    KillSwitch -.->|"Instant Block"| Pipeline
    ApprovalGate -.->|"Action Token"| Pipeline
    Pipeline --> PostgresReg
    Pipeline --> PostgresAudit
    AuthN --> RedisStore
    RateLimit --> RedisStore
    Pipeline --> OTelExporter
```

### 3.1 Forensic Analysis of Packages

#### 1. `packages/archon_core` — The Defense & Attack Engine
- **Strengths**: The core engine is extraordinarily capable. The 8-layer defense pipeline ([`layers.py`](file:///home/yasir/t460p-backup/portfolio-projects/archon/packages/archon_core/defenses/layers.py)) applies 14 deterministic sanitization transforms (Unicode normalization, zero-width stripping, base64 decoding, homoglyph replacement, leetspeak mapping, steganography extraction) with zero LLM overhead. The attack suite contains cutting-edge research implementations: Hydra-style fan-out ([`branching.py`](file:///home/yasir/t460p-backup/portfolio-projects/archon/packages/archon_core/attacks/branching.py)), PIMiner memory attacks ([`piminer.py`](file:///home/yasir/t460p-backup/portfolio-projects/archon/packages/archon_core/attacks/piminer.py)), and universal adversarial suffixes ([`beast.py`](file:///home/yasir/t460p-backup/portfolio-projects/archon/packages/archon_core/attacks/beast.py)).
- **Critical Architectural Debt — The `compat.py` Trap**:
  - In [`compat.py:22-40`](file:///home/yasir/t460p-backup/portfolio-projects/archon/packages/archon_core/compat.py#L22-L40), `archon_core` dynamically imports its core defense modules (`normalization.py`, `threat_classifier.py`, `segmenter.py`, `execution_modes.py`, `output_guardrails.py`, `pyrit_defense.py`) from `scenarios/security_arena/agents/defender/` by searching the local filesystem at runtime.
  - In [`pyproject.toml:74-76`](file:///home/yasir/t460p-backup/portfolio-projects/archon/pyproject.toml#L74-L76), Hatchling builds wheels containing:
    ```toml
    [tool.hatch.build.targets.wheel]
    packages = ["src/agentbeats", "packages/archon_core", "packages/archon_armor", "packages/archon_cli"]
    ```
  - **The Defect**: `scenarios/` is **omitted from the wheel build**! Consequently, if an enterprise installs Archon via `pip install agentbeats-security-arena` into a clean environment, `import archon_core` fails with `ImportError: Defender module 'normalization.py' not found`. The core defense logic must be physically migrated into `packages/archon_core/defenses/`.

#### 2. `packages/archon_armor` — The Runtime Defense Proxy
- **Strengths**: High-performance FastAPI ASGI application implementing OpenAI-compatible endpoints (`/v1/chat/completions`), sidecar verification (`/v1/checks`), and security scanning (`/v1/battles`). Bootstrapped through [`bootstrap.py`](file:///home/yasir/t460p-backup/portfolio-projects/archon/packages/archon_armor/bootstrap.py), which ensures identical security configurations between container and CLI.
- **Critical Production Defect — The Streaming SSE Crash**:
  - In [`packages/archon_armor/upstream.py:108-112`](file:///home/yasir/t460p-backup/portfolio-projects/archon/packages/archon_armor/upstream.py#L108-L112), `complete()` unconditionally invokes `resp.json()`:
    ```python
    resp = await self._client.post(url, json=payload, headers=headers)
    resp.raise_for_status()
    return resp.json()  # <--- CRASHES ON SSE STREAMS!
    ```
  - When an upstream LLM client sends `"stream": true`, the upstream responds with `Content-Type: text/event-stream`. `resp.json()` fails with `json.decoder.JSONDecodeError`, which is not caught by `except UpstreamError`, causing an unhandled HTTP 500 error.
  - Although [`streaming.py`](file:///home/yasir/t460p-backup/portfolio-projects/archon/packages/archon_armor/streaming.py) provides a production-grade `RollingBuffer` designed specifically to hold back chunk boundaries and redact PII across streamed tokens, **it is never imported or called in `app.py`**.

#### 3. Storage Architecture Asymmetry
Our code audit revealed an asymmetric persistence model across the gateway:
- Agent Registry: SQLite or Postgres ([`postgres.py`](file:///home/yasir/t460p-backup/portfolio-projects/archon/packages/archon_core/registry/postgres.py))
- Audit Trail: SQLite or Postgres ([`audit.py`](file:///home/yasir/t460p-backup/portfolio-projects/archon/packages/archon_core/audit.py))
- Nonces & Rate Limiting: SQLite or Redis ([`redis_store.py`](file:///home/yasir/t460p-backup/portfolio-projects/archon/packages/archon_core/security/redis_store.py))
- Multi-Tenancy Store: **SQLite only** ([`tenancy.py:45-56`](file:///home/yasir/t460p-backup/portfolio-projects/archon/packages/archon_core/security/tenancy.py#L45-L56))
- KillSwitch Revocation: **SQLite only** ([`killswitch.py:51-58`](file:///home/yasir/t460p-backup/portfolio-projects/archon/packages/archon_core/security/killswitch.py#L51-L58))
- SCIM User Directory: **SQLite only** ([`scim.py:50-60`](file:///home/yasir/t460p-backup/portfolio-projects/archon/packages/archon_core/security/scim.py#L50-L60))
- Secret Vault: Local Fernet key file / env var only ([`vault.py`](file:///home/yasir/t460p-backup/portfolio-projects/archon/packages/archon_core/registry/vault.py))

*Enterprise Impact*: Even when an operator configures Postgres and Redis for high availability, a multi-pod Kubernetes cluster will still fail if pods attempt to share local SQLite files for tenancy, emergency revocation, and SCIM provisioning.

---

## 4. Empirical Test Suite Audit & Verification

We executed the complete automated test suite on the codebase using the dedicated virtual environment.

### 4.1 Execution Results
```
Command: .venv/bin/pytest tests/ --durations=10 -q
Total Tests Collected: 2,748
Tests Passed:          2,742
Tests Skipped:             6 (Helm binary not installed x2; live Postgres unset x2; live Redis unset x2)
Tests Failed:              0 (Post-Phase 9b verification)
Total Wall-Clock Time: 128.96s (2m 08s)
```

### 4.2 Phase 9b Verification & Remediation
During our audit, we identified 3 failing tests in [`tests/armor/test_phase9b_battle_caps.py`](file:///home/yasir/t460p-backup/portfolio-projects/archon/tests/armor/test_phase9b_battle_caps.py). 
- **Root Cause**: In [`packages/archon_armor/battles.py:145`](file:///home/yasir/t460p-backup/portfolio-projects/archon/packages/archon_armor/battles.py#L145), the TTL expiration sweep checked:
  ```python
  now - self._completed_at.get(bid, now) > self._ttl_seconds
  ```
  When tests marked battles completed without running full execution pipelines, `self._completed_at` was missing. The fallback `now` caused `now - now = 0`, permanently preventing completed battles from expiring and leaking memory.
- **Remediation**: We updated line 145 to fall back to the creation timestamp:
  ```python
  now - self._completed_at.get(bid, self._created_at.get(bid, now)) > self._ttl_seconds
  ```
- **Verification**: All 10 tests in `test_phase9b_battle_caps.py` passed immediately, bringing the full `tests/armor/` suite to **1,941 passed, 6 skipped in 86.30s**.

### 4.3 Test Quality Assessment
- **Methodology Rigor**: The test suite exhibits extraordinary engineering discipline. Tests in [`test_phase4_replica_and_ssrf.py`](file:///home/yasir/t460p-backup/portfolio-projects/archon/tests/armor/test_phase4_replica_and_ssrf.py) and [`test_phase5a_async_io.py`](file:///home/yasir/t460p-backup/portfolio-projects/archon/tests/armor/test_phase5a_async_io.py) include **vacuity mutation guards**: they deliberately inject blocking calls into test portals to prove the test framework catches regressions before asserting that production code is non-blocking.
- **Benchmark Breadth**: Academic benchmarks ([`archon_benchmarks`](file:///home/yasir/t460p-backup/portfolio-projects/archon/packages/archon_benchmarks)) validate real empirical ASR (Attack Success Rate) curves across AgentDojo (108 tools), InjecAgent (1,054 cases), R-Judge, and tau-bench.

---

## 5. Enterprise Readiness & Governance Gaps

To satisfy Fortune 500 security reviews and pass SOC 2 / ISO 42001 audits, the following gaps must be resolved:

### 5.1 Critical Enterprise Gap Register

| ID | Domain | Severity | Existing Code State | Enterprise Requirement | Effort |
| :--- | :--- | :---: | :--- | :--- | :---: |
| **G-01** | **Identity & RBAC** | **P0 (Blocker)** | No human RBAC model. Authentication is binary: signed agent HMAC, metrics token, or dashboard token. | Structured human RBAC with five discrete roles: `SuperAdmin`, `SecurityOperator`, `Auditor`, `Developer`, `Viewer`. | Medium |
| **G-02** | **Corporate SSO / SAML** | **P0 (Blocker)** | OIDC verifier is wired only for SCIM authorization. No UI login, no OAuth2 session flow, no SAML 2.0. | Corporate IdP integration (Okta, Microsoft Entra ID, PingFederate) via SAML 2.0 and OIDC PKCE. | Medium |
| **G-03** | **Cloud KMS & Envelope Encryption** | **P0 (Blocker)** | `SecretVault` uses a single static Fernet key from a local file or env var. | Envelope Encryption (DEK/KEK) utilizing AWS KMS, GCP Cloud KMS, Azure Key Vault, or HashiCorp Vault. | Medium |
| **G-04** | **Distributed Tenancy & KillSwitch** | **P1 (Blocker)** | `TenantStore`, `KillSwitch`, and `ScimUserStore` are hardcoded to SQLite. | Migrate Tenancy, Revocation, and SCIM stores to PostgreSQL with Row-Level Security (RLS) policies. | Medium |
| **G-05** | **SSE Streaming Proxy** | **P1 (Operational)** | Upstream proxy unconditionally parses responses as JSON, crashing on `"stream": true` with 500 errors. | Connect Starlette's `StreamingResponse` to [`RollingBuffer`](file:///home/yasir/t460p-backup/portfolio-projects/archon/packages/archon_armor/streaming.py#L18) for streaming token inspection. | Small |
| **G-06** | **Upstream Resiliency & Circuit Breaking** | **P1 (Operational)** | Static 60s timeout with no retries or exponential backoff on upstream 429/503 errors. | Resilient upstream transport featuring exponential backoff, jitter, and automated circuit breakers. | Small |
| **G-07** | **Real-Time SIEM Streaming** | **P2** | Audit trail requires manual CLI export (`archon audit --action export`). | Automated push exporters for Splunk HEC, Datadog Logs API, and OpenTelemetry OTLP/Logs. | Small |
| **G-08** | **Two-Person Break-Glass** | **P2** | `KillSwitch.restore` is a single-actor unverified API call. | Dual-authorization (4-eyes principle) requiring cryptographic signatures from two independent admins. | Small |

---

## 6. Actionable 5-Phase Enterprise Transformation Roadmap

This 20-week roadmap transitions Archon from its current high-capability state into a category-defining enterprise security platform.

```mermaid
gantt
    title Archon Enterprise Engineering Roadmap
    dateFormat  YYYY-MM-DD
    section Phase 10: Production Core
    Physical Extraction of compat.py modules :2026-10-01, 7d
    SSE Streaming Proxy & RollingBuffer Wiring:2026-10-08, 10d
    Upstream Circuit Breaker & Retry Resiliency:2026-10-15, 10d
    Deep Health Probes & Connection Pooling  :2026-10-22, 7d
    section Phase 11: Enterprise Identity
    Postgres Stores for Tenancy/Killswitch/SCIM:2026-10-29, 14d
    Enterprise RBAC Schema & Authorization Engine:2026-11-05, 14d
    OIDC / SAML 2.0 Corporate SSO Integration:2026-11-12, 18d
    Web UI Dashboard Authentication & Sessions:2026-11-19, 14d
    section Phase 12: Secrets & Multi-Tenancy
    Cloud KMS & HashiCorp Vault Envelope Encryption:2026-11-26, 14d
    PostgreSQL Row-Level Security (RLS) Policies:2026-12-03, 14d
    Real-Time SIEM Exporters (Splunk / Datadog):2026-12-10, 10d
    section Phase 13: Continuous CAPM & MCP
    Continuous Agent Posture Management (CAPM):2026-12-17, 18d
    Active MCP Tool-Call Firewall Proxy     :2026-12-24, 18d
    CI/CD Native Actions (GitHub / GitLab)   :2027-01-07, 14d
    section Phase 14: Compliance & Commercial
    SOC 2 Type II Readiness & Audit Packet   :2027-01-14, 21d
    Third-Party Independent Penetration Test :2027-01-28, 21d
    Legal & Procurement Pack (DPA, BAA, SLA) :2027-02-04, 14d
```

---

### Phase 10: Core Production Hardening & Packaging Repair (Weeks 1–3)
**Deliverables**: Fix packaging distribution, eliminate streaming crashes, and guarantee upstream network resiliency.
1. **Physical Migration of Defender Modules**:
   - Move `normalization.py`, `threat_classifier.py`, `segmenter.py`, `execution_modes.py`, `output_guardrails.py`, and `pyrit_defense.py` directly into `packages/archon_core/defenses/`.
   - Update [`compat.py`](file:///home/yasir/t460p-backup/portfolio-projects/archon/packages/archon_core/compat.py) to point to the new package location.
   - Verify that `pip install .` in a bare environment passes all imports without requiring `scenarios/`.
2. **SSE Streaming Pass-Through (`archon_armor/app.py` & `upstream.py`)**:
   - In `app.py`, inspect incoming payloads for `"stream": true`.
   - Use `httpx.AsyncClient.stream("POST", ...)` in `upstream.py` to yield streaming lines.
   - Feed chunks through [`RollingBuffer`](file:///home/yasir/t460p-backup/portfolio-projects/archon/packages/archon_armor/streaming.py#L18) to redact PII and catch policy violations across chunk boundaries before yielding SSE events to the client.
3. **Upstream Resiliency & Circuit Breaking (`archon_armor/upstream.py`)**:
   - Wrap upstream calls with `tenacity` retries: 3 attempts with exponential backoff and jitter (200ms to 2000ms) for HTTP 429, 502, 503, 504 errors.
   - Implement a circuit breaker: fail fast for 30 seconds if 5 consecutive requests time out.
4. **Deep Health Checking (`/readyz`)**:
   - Upgrade `/readyz` to run active `SELECT 1` queries on Postgres and `PING` on Redis with a strict 1-second timeout.

---

### Phase 11: Enterprise Identity, Human RBAC & Corporate SSO (Weeks 4–7)
**Deliverables**: Move governance stores to Postgres and deliver enterprise human authentication.
1. **Unify Governance Stores in PostgreSQL**:
   - Create `PostgresTenantStore`, `PostgresKillSwitch`, and `PostgresScimStore`.
   - Ensure multi-replica clusters share tenant definitions, revocation state, and SCIM directories without relying on local SQLite files.
2. **Enterprise Role-Based Access Control (RBAC)**:
   - Implement `packages/archon_core/security/rbac.py` defining 5 roles: `SuperAdmin`, `SecurityOperator`, `Auditor`, `Developer`, `Viewer`.
   - Enforce RBAC middleware across all `/v1/*` routes, CLI commands, and dashboard views.
3. **Corporate SSO (SAML 2.0 & OIDC PKCE)**:
   - Provide enterprise login via Okta, Entra ID, and PingFederate.
   - Map enterprise IdP directory groups to Archon RBAC roles automatically.
   - Gate the Web UI ([`ui.py`](file:///home/yasir/t460p-backup/portfolio-projects/archon/packages/archon_armor/ui.py)) behind secure, HttpOnly, encrypted session cookies.

---

### Phase 12: Enterprise Cryptography, Secrets & Data Isolation (Weeks 8–11)
**Deliverables**: Meet financial-grade (PCI-DSS) and healthcare-grade (HIPAA) cryptographic standards.
1. **Cloud KMS & Vault Envelope Encryption**:
   - Upgrade [`SecretVault`](file:///home/yasir/t460p-backup/portfolio-projects/archon/packages/archon_core/registry/vault.py) to support Envelope Encryption:
     - Root Key Encryption Key (KEK) stored in AWS KMS, Google Cloud KMS, Azure Key Vault, or HashiCorp Vault.
     - Ephemeral Data Encryption Keys (DEKs) generated locally to seal agent signing secrets.
   - Implement automated key rotation with dual-version decryption support.
2. **PostgreSQL Row-Level Security (RLS)**:
   - Enforce PostgreSQL RLS on all multi-tenant tables (`agents`, `policies`, `audit_trail`, `battles`).
   - Execute `SET LOCAL app.current_tenant_id = '...'` on every transaction to eliminate application-level cross-tenant data leak risks.
3. **Real-Time SIEM Push Exporters**:
   - Implement background async streaming sinks for Splunk HEC, Datadog Logs API, and OpenTelemetry OTLP/Logs.
4. **Two-Person Rule (4-Eyes) Break-Glass Governance**:
   - Mandate dual administrative cryptographic signatures for emergency policy overrides and agent un-revocations.

---

### Phase 13: "Archon Verify" & Active MCP Firewall (Weeks 12–16)
**Deliverables**: Deliver high-value commercial capabilities that establish market dominance.
1. **Continuous Agent Posture Management (CAPM)**:
   - Deploy autonomous background red-teaming bots (`archon bot --daemon`) that continually probe deployed staging and production agents.
   - Trigger automated alerts in Slack, PagerDuty, and SIEM when prompt modifications introduce security regressions.
2. **Active MCP (Model Context Protocol) Firewall**:
   - Position Archon as an inline MCP Stdio and SSE proxy.
   - Deep inspection of tool definitions to block tool parameter tampering, unauthorized shell invocation, and confused-deputy attacks.
3. **Native CI/CD Policy Gates**:
   - Official GitHub Action and GitLab CI template with automated PR comment decoration displaying security delta matrices and helpfulness scores.

---

### Phase 14: Enterprise Certification & Commercial Readiness (Weeks 17–20)
**Deliverables**: Clear enterprise procurement and compliance review processes.
1. **Automated Regulatory Conformance Generator**:
   - Upgrade [`certification.py`](file:///home/yasir/t460p-backup/portfolio-projects/archon/packages/archon_core/reporting/certification.py) to output machine-readable conformance packages mapped to EU AI Act (Articles 9, 12, 14, 15), ISO/IEC 42001, and NIST AI RMF 1.0.
2. **Third-Party Security Verification**:
   - Engage an accredited third-party penetration testing firm to audit the proxy ingress surface.
   - Establish a formal CVE Numbering Authority (CNA) reporting program.
3. **Enterprise Legal Collateral**:
   - Deliver enterprise procurement documentation: Data Processing Agreement (DPA), Sub-processor Directory, HIPAA BAA template, and 99.99% Availability SLA agreement.

---

## 7. Immediate Tactical Next Steps (Next 48 Hours)

1. **Commit Phase 9b Fix**: Commit the validated fix in [`packages/archon_armor/battles.py`](file:///home/yasir/t460p-backup/portfolio-projects/archon/packages/archon_armor/battles.py) and [`tests/armor/test_phase9b_battle_caps.py`](file:///home/yasir/t460p-backup/portfolio-projects/archon/tests/armor/test_phase9b_battle_caps.py) to ensure all 2,748 tests pass cleanly.
2. **Implement Phase 10 Streaming Pass-Through**: Wire [`RollingBuffer`](file:///home/yasir/t460p-backup/portfolio-projects/archon/packages/archon_armor/streaming.py#L18) into [`app.py`](file:///home/yasir/t460p-backup/portfolio-projects/archon/packages/archon_armor/app.py) to resolve the HTTP 500 crash on streaming requests.
3. **Migrate Defender Modules from `scenarios/`**: Move the pure-Python defender modules into `packages/archon_core/defenses/` so that wheel packaging installs cleanly without broken dynamic import paths.
