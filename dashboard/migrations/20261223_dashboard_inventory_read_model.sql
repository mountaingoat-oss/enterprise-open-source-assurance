-- PostgreSQL dashboard read-model schema only.
-- Data population is deliberately performed by the bounded Python backfill utility.
BEGIN;

CREATE TABLE IF NOT EXISTS dashboard_inventory_packages (
  assessment_id VARCHAR(120) NOT NULL, package_id TEXT NOT NULL,
  package_name TEXT NOT NULL DEFAULT '', package_namespace TEXT NOT NULL DEFAULT '',
  package_version TEXT NOT NULL DEFAULT '', package_purl TEXT NOT NULL DEFAULT '',
  package_ecosystem TEXT NOT NULL DEFAULT '', package_document JSONB NOT NULL,
  PRIMARY KEY (assessment_id, package_id)
);
CREATE INDEX IF NOT EXISTS ix_dashboard_inventory_packages_name
  ON dashboard_inventory_packages (assessment_id, lower(package_name));
CREATE INDEX IF NOT EXISTS ix_dashboard_inventory_packages_purl
  ON dashboard_inventory_packages (assessment_id, package_purl);

CREATE TABLE IF NOT EXISTS dashboard_inventory_associations (
  assessment_id VARCHAR(120) NOT NULL, package_id TEXT NOT NULL,
  module_selector TEXT NOT NULL DEFAULT '', record_document JSONB NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_dashboard_inventory_associations_package
  ON dashboard_inventory_associations (assessment_id, package_id);

CREATE TABLE IF NOT EXISTS dashboard_inventory_observations (
  assessment_id VARCHAR(120) NOT NULL, package_id TEXT NOT NULL, record_document JSONB NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_dashboard_inventory_observations_package
  ON dashboard_inventory_observations (assessment_id, package_id);

CREATE TABLE IF NOT EXISTS dashboard_inventory_findings (
  assessment_id VARCHAR(120) NOT NULL, package_id TEXT NOT NULL,
  advisory_id TEXT NOT NULL DEFAULT '', record_document JSONB NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_dashboard_inventory_findings_package
  ON dashboard_inventory_findings (assessment_id, package_id);

CREATE TABLE IF NOT EXISTS dashboard_inventory_outcomes (
  assessment_id VARCHAR(120) NOT NULL, package_id TEXT NOT NULL,
  query_status TEXT NOT NULL DEFAULT '', record_document JSONB NOT NULL,
  PRIMARY KEY (assessment_id, package_id)
);
CREATE INDEX IF NOT EXISTS ix_dashboard_inventory_outcomes_status
  ON dashboard_inventory_outcomes (assessment_id, query_status);

CREATE TABLE IF NOT EXISTS dashboard_inventory_meta (
  assessment_id VARCHAR(120) PRIMARY KEY,
  generation JSONB NOT NULL DEFAULT '{}'::jsonb,
  inventory_summary JSONB NOT NULL DEFAULT '{}'::jsonb,
  vulnerability_summary JSONB NOT NULL DEFAULT '{}'::jsonb,
  semantics JSONB NOT NULL DEFAULT '{}'::jsonb,
  package_total INTEGER NOT NULL DEFAULT 0,
  unmatched_observations JSONB NOT NULL DEFAULT '[]'::jsonb
);

COMMIT;
