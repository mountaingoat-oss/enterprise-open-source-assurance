-- EOSA dashboard bounded-read model (PostgreSQL).
-- Idempotent backfill: preserves the original assessment documents as source of record.
BEGIN;

CREATE TABLE IF NOT EXISTS dashboard_inventory_packages (
  assessment_id VARCHAR(120) NOT NULL, package_id TEXT NOT NULL,
  package_name TEXT NOT NULL DEFAULT '', package_namespace TEXT NOT NULL DEFAULT '',
  package_version TEXT NOT NULL DEFAULT '', package_purl TEXT NOT NULL DEFAULT '',
  package_ecosystem TEXT NOT NULL DEFAULT '', package_document JSONB NOT NULL,
  PRIMARY KEY (assessment_id, package_id)
);
CREATE INDEX IF NOT EXISTS ix_dashboard_inventory_packages_name ON dashboard_inventory_packages (assessment_id, lower(package_name));
CREATE INDEX IF NOT EXISTS ix_dashboard_inventory_packages_purl ON dashboard_inventory_packages (assessment_id, package_purl);

CREATE TABLE IF NOT EXISTS dashboard_inventory_associations (
  assessment_id VARCHAR(120) NOT NULL, package_id TEXT NOT NULL,
  module_selector TEXT NOT NULL DEFAULT '', record_document JSONB NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_dashboard_inventory_associations_package ON dashboard_inventory_associations (assessment_id, package_id);

CREATE TABLE IF NOT EXISTS dashboard_inventory_observations (
  assessment_id VARCHAR(120) NOT NULL, package_id TEXT NOT NULL, record_document JSONB NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_dashboard_inventory_observations_package ON dashboard_inventory_observations (assessment_id, package_id);

CREATE TABLE IF NOT EXISTS dashboard_inventory_findings (
  assessment_id VARCHAR(120) NOT NULL, package_id TEXT NOT NULL,
  advisory_id TEXT NOT NULL DEFAULT '', record_document JSONB NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_dashboard_inventory_findings_package ON dashboard_inventory_findings (assessment_id, package_id);

CREATE TABLE IF NOT EXISTS dashboard_inventory_outcomes (
  assessment_id VARCHAR(120) NOT NULL, package_id TEXT NOT NULL,
  query_status TEXT NOT NULL DEFAULT '', record_document JSONB NOT NULL,
  PRIMARY KEY (assessment_id, package_id)
);
CREATE INDEX IF NOT EXISTS ix_dashboard_inventory_outcomes_status ON dashboard_inventory_outcomes (assessment_id, query_status);

-- Rebuild each assessment's read-model rows from the canonical JSON documents.
-- DELETE + INSERT is transactional and safe to rerun; the source documents are untouched.
DO $$
DECLARE a RECORD;
BEGIN
  FOR a IN SELECT assessment_id, inventory_document::jsonb AS inv,
                  vulnerability_document::jsonb AS vuln
           FROM assessment_inventory LOOP
    DELETE FROM dashboard_inventory_packages WHERE assessment_id = a.assessment_id;
    DELETE FROM dashboard_inventory_associations WHERE assessment_id = a.assessment_id;
    DELETE FROM dashboard_inventory_observations WHERE assessment_id = a.assessment_id;
    DELETE FROM dashboard_inventory_findings WHERE assessment_id = a.assessment_id;
    DELETE FROM dashboard_inventory_outcomes WHERE assessment_id = a.assessment_id;

    INSERT INTO dashboard_inventory_packages
      (assessment_id, package_id, package_name, package_namespace, package_version, package_purl, package_ecosystem, package_document)
    SELECT a.assessment_id, x->>'package_id', COALESCE(x->>'name',''),
           COALESCE(x->>'namespace',''), COALESCE(x->>'version',''),
           COALESCE(x->>'purl',''), COALESCE(x->>'ecosystem',''), x
    FROM jsonb_array_elements(COALESCE(a.inv->'canonical_packages','[]'::jsonb)) x
    WHERE NULLIF(x->>'package_id','') IS NOT NULL
    ON CONFLICT (assessment_id, package_id) DO UPDATE SET
      package_name=EXCLUDED.package_name, package_namespace=EXCLUDED.package_namespace,
      package_version=EXCLUDED.package_version, package_purl=EXCLUDED.package_purl,
      package_ecosystem=EXCLUDED.package_ecosystem, package_document=EXCLUDED.package_document;

    INSERT INTO dashboard_inventory_associations (assessment_id, package_id, module_selector, record_document)
    SELECT a.assessment_id, x->>'package_id', COALESCE(x->>'module_selector',''), x
    FROM jsonb_array_elements(COALESCE(a.inv->'package_module_associations','[]'::jsonb)) x
    WHERE NULLIF(x->>'package_id','') IS NOT NULL;

    INSERT INTO dashboard_inventory_observations (assessment_id, package_id, record_document)
    SELECT a.assessment_id, x->>'package_id', x
    FROM jsonb_array_elements(COALESCE(a.inv->'package_observations','[]'::jsonb)) x
    WHERE NULLIF(x->>'package_id','') IS NOT NULL;

    INSERT INTO dashboard_inventory_findings (assessment_id, package_id, advisory_id, record_document)
    SELECT a.assessment_id, x->>'package_id', COALESCE(x->>'advisory_id',''), x
    FROM jsonb_array_elements(COALESCE(a.vuln->'findings','[]'::jsonb)) x
    WHERE NULLIF(x->>'package_id','') IS NOT NULL;

    INSERT INTO dashboard_inventory_outcomes (assessment_id, package_id, query_status, record_document)
    SELECT a.assessment_id, x->>'package_id', COALESCE(x->>'query_status',''), x
    FROM jsonb_array_elements(COALESCE(a.vuln->'package_query_outcomes','[]'::jsonb)) x
    WHERE NULLIF(x->>'package_id','') IS NOT NULL
    ON CONFLICT (assessment_id, package_id) DO UPDATE SET
      query_status=EXCLUDED.query_status, record_document=EXCLUDED.record_document;
  END LOOP;
END $$;

COMMIT;
