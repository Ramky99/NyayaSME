# NyayaSME

Legal-document understanding and response-workflow MVP for Indian small businesses.

## Included in this update

- Professionalized the entry experience and removed the hardcoded demo phone/PIN.
- Supabase Phone OTP request and verification flow.
- Session restoration, refresh, auth-state listener, sign-out, and protected navigation.
- Existing SME demo scenarios, dashboard, document upload demonstration, analysis, response-draft options, copy action, and browser speech synthesis remain.
- Baseline multi-tenant IAM SQL for profiles, organizations, memberships, roles, RLS, and private Storage policies.

## Supabase setup

1. Create a Supabase project.
2. Enable **Authentication → Providers → Phone** and configure a supported SMS provider.
3. Set the Supabase project URL and public anon/publishable key in `supabase-config.js`.
4. Run `supabase/schema.sql` in the Supabase SQL Editor.
5. Create a **private** Storage bucket named `legal-documents`.
6. Configure production site URL, allowed redirect URLs, and SMS rate limits in Supabase.
7. Serve the site over HTTPS.

Only the public anon/publishable key belongs in browser code. Never commit a service_role key, database password, SMS provider secret, or other privileged credential.

## IAM design

- `profiles`: identity profile linked to `auth.users`.
- `organizations`: business tenants.
- `organization_memberships`: user membership and role.
- Roles: owner, admin, legal_advisor, employee, auditor.
- RLS policies restrict records to tenant members.
- Storage object path: `<organization_uuid>/<user_uuid>/<file_name>`.
- `create_organization_and_owner(org_name)` securely creates a tenant and assigns the caller as owner.

## Important boundary

The upload and AI analysis steps remain demonstrators. They do not yet store files in Supabase Storage or call a production AI/legal-analysis backend. Before production, connect them through authenticated server-side processing with tenant authorization, file validation, malware scanning, retention controls, and audit events.

The frontend navigation gate is only a user-experience control. It is not a security boundary. Every API, database table, and storage operation must enforce authorization independently.

## Next steps

1. Configure and test SMS delivery.
2. Implement organization onboarding and team invitations.
3. Connect uploads to private tenant-scoped Storage.
4. Add authenticated backend document processing and AI orchestration.
5. Add MFA for privileged users, audit events, security tests, and operational monitoring.
