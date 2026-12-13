# Enterprise Open-Source Assurance

**Adopt Open Source with Enterprise Confidence.**

A customer-controlled assurance framework for evaluating open-source technologies across security, software composition, licensing, build integrity, operational readiness, and verifiable evidence.

## What this is

Enterprise Open-Source Assurance (EOSA) helps an enterprise answer five adoption questions:

1. Is the project and release suitable for the intended use?
2. What security risks and known vulnerabilities apply to the selected source or artefact?
3. Are the component and dependency licences compatible with enterprise policy?
4. Can the product be built, deployed, operated, and maintained responsibly?
5. Is there a reproducible evidence package supporting the adoption decision?

EOSA orchestrates established tools and adds the assurance profile, policy interpretation, evidence model, and engineering review around their results. It is not intended to replace specialist scanners.

## Operating principle: customer-controlled execution

Assessment runs in the customer's environment. Source code, build credentials, production credentials, and primary evidence remain under customer control. The initial implementation is a CI workflow that runs in the repository owner’s GitHub Actions environment.

The provider does not need source-code access or unrestricted access to customer infrastructure. Any future evidence exchange must be explicit, authenticated, minimal, and customer-approved.

## Initial scope

The first product profile is **Apache NiFi**. The initial vertical slice will establish:
- a versioned NiFi assessment profile;
- a repeatable CI entry point;
- machine-readable evidence and an assessment manifest;
- clear separation between observations, applicability decisions, remediation, retesting, and accepted exceptions.

The NiFi project source remains an external assessment target. It is not copied into this repository.

## Non-goals for the initial milestone

- A generic vulnerability scanner.
- A SaaS control plane or multi-tenant dashboard.
- A Kubernetes operator or managed scanning cluster.
- A claim that a scan proves software is secure or CVE-free.
- Automatic modification of customer or upstream source code.
- Production penetration testing or active runtime probing without explicit scope and authorisation.

## Repository layout

```text
.
├── .github/workflows/       # Customer-executed CI entry points
├── docs/architecture/       # Trust model and design decisions
├── evidence/schemas/        # Machine-readable evidence contracts
└── product-profiles/nifi/   # NiFi-specific assessment scope
```

## Current implementation status

This repository is the product foundation, not yet a complete assurance engine. The workflow and profile are an initial scaffold. Scanner coverage, pinned tool versions, policy thresholds, and report generation must be implemented and validated before describing it as a production-grade assessment.

## Principles

- **Customer ownership:** the customer controls source, execution environment, credentials, evidence, and signing keys.
- **Least privilege:** jobs receive only the permissions they require.
- **Reproducibility:** record source revision, tool versions, policy version, scope, and timestamps.
- **Transparency:** disclose scanner limitations, unassessed areas, and exceptions.
- **Evidence integrity:** hash evidence and support customer-side signing; a signature proves integrity and origin, not the correctness of a finding.
- **No false assurance:** distinguish detected findings from confirmed applicability and verified remediation.

## Getting started

1. Review [the architecture and trust boundaries](docs/architecture/customer-controlled-execution.md).
2. Review the [NiFi product profile](product-profiles/nifi/product.yaml).
3. Inspect the [evidence manifest schema](evidence/schemas/manifest.schema.json).
4. The initial workflow can be run manually from the Actions tab. It is intentionally a scaffolding step until scanner execution and report validation are completed.

## Security

Do not submit production credentials, proprietary source code, customer artefacts, or confidential findings to this repository. Use a customer-controlled fork or private assessment repository for customer-specific evidence. Report suspected vulnerabilities in this project privately to the repository owner.

## Licence

No licence has been selected yet. Until a licence is added, do not assume that this repository grants permission to reuse, modify, or redistribute its contents.
