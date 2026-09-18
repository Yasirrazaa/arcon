# Enterprise Legal Collateral (Phase 14.3)

## Data Processing Agreement (DPA)
This DPA is incorporated into the Archon Enterprise Master Services Agreement. 
- **Sub-processor Directory**: Archon utilizes zero external sub-processors for inline traffic when deployed on-premise or within customer VPCs. For SaaS telemetry, data is routed to Datadog (US-East) and Splunk Cloud.
- **Data Minimization**: Prompts and responses are inspected in memory and streamed via `RollingBuffer` without persistent storage unless explicitly flagged for the `audit_trail`.

## HIPAA Business Associate Agreement (BAA)
Archon's Enterprise edition satisfies HIPAA Security Rule safeguards:
- EPHI is encrypted at rest using Cloud KMS Envelope Encryption (Phase 12.1).
- EPHI transit is encrypted via TLS 1.3.
- RLS enforces strict isolation of healthcare provider instances (Phase 12.2).

## 99.99% Availability SLA
- **Proxy Latency**: <5ms P99 overhead added to upstream LLM API calls.
- **Failover**: Archon is fully stateless (excluding PostgreSQL configurations) and supports N-way active-active Kubernetes replica scaling.
- **Circuit Breakers**: Native exponential backoff and circuit breaking guarantees that backend IdP/Registry latency will not cascade into the datapath.
