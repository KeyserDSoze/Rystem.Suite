-- Authoritative non-security display revision, independent of delivery state.
-- Existing organizations share revision 1 only across distinct scoped IDs.
ALTER TABLE identity.organizations
    ADD COLUMN summary_revision bigint NOT NULL DEFAULT 1 CHECK (summary_revision>0);
CREATE SEQUENCE identity.organization_summary_revision_seq
    AS bigint START WITH 2 MINVALUE 2 NO CYCLE CACHE 1;
REVOKE ALL ON SEQUENCE identity.organization_summary_revision_seq
    FROM PUBLIC,rsuite_catalog_runtime,rsuite_catalog_worker,rsuite_catalog_admin,
         rsuite_catalog_issuer,rsuite_catalog_grantor;

-- Allocate under the organization row's update lock; gaps on rollback are safe.
-- No caller-supplied revision, dynamic SQL, or direct sequence grants.
CREATE FUNCTION identity.assign_organization_summary_revision() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
    IF TG_OP='INSERT' THEN
        NEW.summary_revision := nextval('identity.organization_summary_revision_seq'::regclass);
    ELSIF NEW.slug IS DISTINCT FROM OLD.slug
          OR NEW.display_name IS DISTINCT FROM OLD.display_name THEN
        NEW.summary_revision := nextval('identity.organization_summary_revision_seq'::regclass);
    ELSE
        NEW.summary_revision := OLD.summary_revision;
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION identity.assign_organization_summary_revision()
    FROM PUBLIC,rsuite_catalog_runtime,rsuite_catalog_worker,rsuite_catalog_admin,
         rsuite_catalog_issuer,rsuite_catalog_grantor;
CREATE TRIGGER assign_organization_summary_revision
    BEFORE INSERT OR UPDATE ON identity.organizations
    FOR EACH ROW EXECUTE FUNCTION identity.assign_organization_summary_revision();
