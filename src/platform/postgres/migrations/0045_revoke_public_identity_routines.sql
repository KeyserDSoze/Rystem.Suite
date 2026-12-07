-- The new maintenance login has identity schema USAGE, so legacy PUBLIC
-- routine privileges must not implicitly widen its retention-only capability.
-- Preserve explicit per-role grants and existing trigger bindings.
REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA identity FROM PUBLIC;
