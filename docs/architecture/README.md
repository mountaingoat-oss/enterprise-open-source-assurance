# EOSA Architecture Documentation

This directory is the maintained architecture reference for Enterprise Open-Source Assurance (EOSA).

## Architecture overview

- [System and technology architecture](system-overview.md) — system context, deployment topology, trust boundaries, and technology responsibilities.
- [Compatibility validation v1](compatibility-validation-v1.md) — request lifecycle, worker execution, evidence submission, and compatibility decision.
- [Kubernetes compatibility workers](k3s-compatibility-workers.md) — k3s deployment, isolation, security controls, and operational constraints.
- [Multi-ecosystem assessment ADR](adr-0001-multi-ecosystem-assessment-architecture.md) — target stages and normalized dependency graph contract.
- [Maven dependency graph](maven-dependency-graph.md) — Maven graph collection and interpretation.
- [Maven reactor transitive resolver](maven-reactor-transitive-resolver.md) — Maven reactor and transitive ownership behavior.
- [Remediation engine](remediation-engine-v1.md) — remediation workflow and evidence boundaries.
- [Vulnerability module impact](vulnerability-module-impact.md) — package-to-module impact evidence.
- [Dashboard architecture v1](dashboard-v1.md) and [v2](dashboard-v2.md) — dashboard architecture decisions.

## Diagram and documentation standards

1. Architecture diagrams belong in the same Markdown document as the explanation they describe.
2. Use Mermaid for diagrams whose source should remain easy to review and update in pull requests. GitHub renders Mermaid code blocks directly in Markdown.
3. Use SVG assets under `docs/architecture/images/` when a diagram needs precise visual composition, branding, or a presentation-quality layout. Embed them with relative paths.
4. Keep diagram source version-controlled. For SVG assets, retain an editable source (for example, Mermaid or a documented source file) alongside the rendered asset.
5. Label trust boundaries, namespaces, external dependencies, data stores, and asynchronous transitions explicitly.
6. Distinguish implemented behavior from target architecture and pending work. Use status labels in the document text; a diagram must not imply that a planned component is already deployed.
7. Update the relevant diagram and this index in the same pull request as a material architecture change.
8. Record durable decisions and cross-document constraints in the repository-root [project context](../../project-context.md).

## Change checklist

For every material architecture change:

- [ ] Update the relevant architecture decision or design document.
- [ ] Update affected Mermaid/SVG diagrams.
- [ ] Update the project context decision log.
- [ ] Check relative links and diagram labels.
- [ ] Confirm that diagrams distinguish implemented behavior from planned behavior.
