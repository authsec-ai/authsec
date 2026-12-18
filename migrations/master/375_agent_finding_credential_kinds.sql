-- 375_agent_finding_credential_kinds.sql
--
-- Agent runtime findings about IAM users' long-term keys
-- (SPEC-agent-runtime-visibility.md §5.5,
-- services/agent_runtime_credential_findings.go): agent_finding admits two
-- more kinds, every earlier kind kept --
--   orphaned_machine_identity  an IAM user with an active access key, no
--                              console password and no owner tag
--   user_key_in_workload       a long-term IAM user key whose CloudTrail
--                              records show it running inside AWS compute
--
-- Expand only (a CHECK widened); idempotent. 001_bootstrap.sql carries the
-- same block at its end.

DO $$
BEGIN
    IF to_regclass('public.agent_finding') IS NOT NULL THEN
        ALTER TABLE public.agent_finding DROP CONSTRAINT IF EXISTS agent_finding_kind_chk;
        ALTER TABLE public.agent_finding ADD CONSTRAINT agent_finding_kind_chk
            CHECK (kind IN ('shared_role', 'human_credentials', 'long_lived_key', 'model_key_secret',
                            'ai_config_hint', 'ai_network_traffic', 'unaccounted_model_usage',
                            'orphaned_machine_identity', 'user_key_in_workload'));
    END IF;
END $$;
