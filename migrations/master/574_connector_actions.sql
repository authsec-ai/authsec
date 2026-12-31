-- ============================================================================
-- 574: actions for the Google, HubSpot, Notion and Jira connectors.
--
-- The four were in the catalog without an action, so a connection to them
-- could do nothing. Their OAuth rows change too:
--   hubspot  the token URL (HubSpot ends /oauth/v1/token on 2027-02-16) and
--            the scopes; "oauth" is the one every HubSpot app requires
--   jira     offline_access by default: without it Atlassian returns no
--            refresh token and the connection stops after an hour
--   google   default scopes for the two services that have actions
-- A value an operator changed is left alone.
--
-- Data only. Idempotent. 001_bootstrap.sql carries the same block at its end.
-- ============================================================================

UPDATE public.connector_providers
   SET oauth_token_url = 'https://api.hubapi.com/oauth/2026-03/token', updated_at = now()
 WHERE key = 'hubspot' AND oauth_token_url = 'https://api.hubapi.com/oauth/v1/token';
UPDATE public.connector_providers
   SET oauth_scopes_supported = array_prepend('oauth', oauth_scopes_supported), updated_at = now()
 WHERE key = 'hubspot' AND NOT 'oauth' = ANY (oauth_scopes_supported);
UPDATE public.connector_providers
   SET oauth_default_scopes = '{oauth,crm.objects.contacts.read,crm.objects.contacts.write}'::text[], updated_at = now()
 WHERE key = 'hubspot' AND oauth_default_scopes = '{}'::text[];

UPDATE public.connector_providers
   SET oauth_default_scopes = '{read:jira-work,write:jira-work,offline_access}'::text[], updated_at = now()
 WHERE key = 'jira' AND oauth_default_scopes = '{read:jira-work,write:jira-work}'::text[];

UPDATE public.connector_providers
   SET oauth_scopes_supported = array_append(oauth_scopes_supported, 'https://www.googleapis.com/auth/calendar.events'), updated_at = now()
 WHERE key = 'google' AND NOT 'https://www.googleapis.com/auth/calendar.events' = ANY (oauth_scopes_supported);
UPDATE public.connector_providers
   SET oauth_default_scopes = '{https://www.googleapis.com/auth/gmail.send,https://www.googleapis.com/auth/calendar.events}'::text[], updated_at = now()
 WHERE key = 'google' AND oauth_default_scopes = '{}'::text[];

INSERT INTO public.connector_actions
    (provider_key, action_key, display_name, adapter_key, http_method, input_schema, required_scopes)
VALUES
    ('google', 'sendEmail', 'Send an email from Gmail', 'google', 'POST',
        '{"type":"object","required":["to","subject","text"],"properties":{"to":{"type":"string","description":"one email address"},"subject":{"type":"string"},"text":{"type":"string","description":"plain text"}}}'::jsonb,
        '{https://www.googleapis.com/auth/gmail.send}'::text[]),
    ('google', 'createEvent', 'Create a calendar event', 'google', 'POST',
        '{"type":"object","required":["title","start","end"],"properties":{"title":{"type":"string"},"start":{"type":"string","description":"RFC 3339 with an offset, such as 2027-01-15T10:00:00Z"},"end":{"type":"string","description":"RFC 3339 with an offset, such as 2027-01-15T10:00:00Z"},"description":{"type":"string"},"calendar_id":{"type":"string","description":"defaults to the primary calendar"}}}'::jsonb,
        '{https://www.googleapis.com/auth/calendar.events}'::text[]),
    ('google', 'listEvents', 'List calendar events', 'google', 'GET',
        '{"type":"object","required":["from","to"],"properties":{"from":{"type":"string","description":"RFC 3339 with an offset, such as 2027-01-15T10:00:00Z"},"to":{"type":"string","description":"RFC 3339 with an offset, such as 2027-01-15T10:00:00Z"},"calendar_id":{"type":"string","description":"defaults to the primary calendar"},"max_results":{"type":"integer","minimum":1,"maximum":50,"description":"defaults to 10"}}}'::jsonb,
        '{https://www.googleapis.com/auth/calendar.events}'::text[]),
    ('hubspot', 'getContact', 'Get a HubSpot contact by email', 'hubspot', 'GET',
        '{"type":"object","required":["email"],"properties":{"email":{"type":"string"}}}'::jsonb,
        '{crm.objects.contacts.read}'::text[]),
    ('hubspot', 'createContact', 'Create a HubSpot contact', 'hubspot', 'POST',
        '{"type":"object","required":["email"],"properties":{"email":{"type":"string"},"firstname":{"type":"string"},"lastname":{"type":"string"},"company":{"type":"string"},"jobtitle":{"type":"string"},"phone":{"type":"string"}}}'::jsonb,
        '{crm.objects.contacts.write}'::text[]),
    ('notion', 'search', 'Search Notion pages by title', 'notion', 'POST',
        '{"type":"object","required":["query"],"properties":{"query":{"type":"string"},"page_size":{"type":"integer","minimum":1,"maximum":50,"description":"defaults to 10"}}}'::jsonb,
        '{}'::text[]),
    ('notion', 'createPage', 'Create a Notion page', 'notion', 'POST',
        '{"type":"object","required":["parent_page_id","title"],"properties":{"parent_page_id":{"type":"string","description":"id of the page to create it under"},"title":{"type":"string"},"markdown":{"type":"string","description":"page content"}}}'::jsonb,
        '{}'::text[]),
    ('jira', 'listSites', 'List the Jira sites of the connection', 'jira', 'GET',
        '{"type":"object","required":[],"properties":{}}'::jsonb,
        '{read:jira-work}'::text[]),
    ('jira', 'searchIssues', 'Search Jira issues', 'jira', 'POST',
        '{"type":"object","required":["cloud_id","jql"],"properties":{"cloud_id":{"type":"string","description":"site id from listSites"},"jql":{"type":"string"},"max_results":{"type":"integer","minimum":1,"maximum":50,"description":"defaults to 10"}}}'::jsonb,
        '{read:jira-work}'::text[]),
    ('jira', 'createIssue', 'Create a Jira issue', 'jira', 'POST',
        '{"type":"object","required":["cloud_id","project_key","summary"],"properties":{"cloud_id":{"type":"string","description":"site id from listSites"},"project_key":{"type":"string"},"summary":{"type":"string"},"issue_type":{"type":"string","description":"defaults to Task"},"description":{"type":"string","description":"plain text"}}}'::jsonb,
        '{write:jira-work}'::text[])
ON CONFLICT (provider_key, action_key) DO NOTHING;
