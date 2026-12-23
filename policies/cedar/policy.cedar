// Ironstone Gateway — Cedar policy set.
//
// Evaluation is default-deny: no permit means deny. Every `forbid` wins over any
// `permit`, which is why the hard rules (tenant boundary, MFA, reason, PQ
// envelope) are written as forbids and not as conditions inside permits.
//
// Relationships (owner / admin / editor / member) are NOT here: they are
// OpenFGA's (../openfga/model.fga). The gateway runs both blocks and requires
// both to allow. Policy ids are stable so an audit line can name the rule that
// decided: `cedar/forbid-cross-tenant`, `cedar/forbid-no-reason`.

// ---------------------------------------------------------------------------
// Hard forbids
// ---------------------------------------------------------------------------

// F1 — a tenant is a boundary. Nothing crosses it except a platform admin.
@id("forbid-cross-tenant")
forbid (
  principal,
  action,
  resource
)
when {
  principal has tenant &&
  resource has tenant &&
  principal.tenant != resource.tenant &&
  !(principal is Ironstone::AdminUser && principal.roles.contains("platform-admin"))
};

// F2 — an inactive admin user is nobody.
@id("forbid-inactive-admin")
forbid (principal is Ironstone::AdminUser, action, resource)
when { !principal.active };

// F3 — an expired or revoked API key is nobody.
@id("forbid-dead-api-key")
forbid (principal is Ironstone::ApiKey, action, resource)
when { !principal.active || principal.expired };

// F4 — a suspended, disabled or not-yet-onboarded tenant is read-only for
// everyone except a platform admin holding a ticket.
@id("forbid-inactive-tenant")
forbid (principal, action, resource)
when {
  context has tenantStatus &&
  context.tenantStatus != "Active" &&
  action != Ironstone::Action::"manageTenant" &&
  !(principal is Ironstone::AdminUser && principal.roles.contains("platform-admin") &&
    context has ticket && context.ticket != "")
};

// F5 — nothing that changes state happens without MFA **in this session**.
//
// Scoped to `AdminUser`: MFA is a human-session control. An API does not do MFA — a machine
// caller is an `Ironstone::ApiKey` and is governed by its scope (P3/P4) and its expiry (F3)
// instead. Applying this forbid to an ApiKey made every API call a session that could never
// satisfy it.
@id("forbid-write-without-mfa")
forbid (principal is Ironstone::AdminUser, action, resource)
when {
  action in [
    Ironstone::Action::"edit",
    Ironstone::Action::"importSpec",
    Ironstone::Action::"publish",
    Ironstone::Action::"deploy",
    Ironstone::Action::"rollback",
    Ironstone::Action::"rotateKey",
    Ironstone::Action::"exportSigned",
    Ironstone::Action::"manageTenant",
    Ironstone::Action::"manageIdentity"
  ] &&
  !(context has mfa && context.mfa)
};

// F6 — a deployment without a stated reason is refused. This is the Cedar half
// of the dashboard's `check_reason`; the same rule, enforced at the gateway.
@id("forbid-deploy-without-reason")
forbid (
  principal,
  action == Ironstone::Action::"deploy",
  resource is Ironstone::Release
)
when {
  !(context has reason) || context.reason == ""
};

// F7 — production deploys need an approval on record and a change window.
@id("forbid-prod-deploy-unapproved")
forbid (
  principal,
  action == Ironstone::Action::"deploy",
  resource is Ironstone::Release
)
when {
  context has environment &&
  context.environment == "prod" &&
  !(context has approved && context.approved)
};

@id("forbid-prod-deploy-outside-window")
forbid (
  principal,
  action == Ironstone::Action::"deploy",
  resource is Ironstone::Release
)
when {
  context has environment &&
  context.environment == "prod" &&
  !(context has inChangeWindow && context.inChangeWindow)
};

// F8 — an API key may deploy only if it carries the scope for it.
@id("forbid-deploy-scope")
forbid (
  principal is Ironstone::ApiKey,
  action == Ironstone::Action::"deploy",
  resource is Ironstone::Release
)
when {
  !(principal.scopes.contains("deploy") || principal.scopes.contains("admin:*"))
};

// F9 — the runtime path: the gateway's own decision order, as policy.
// 401 — nothing authenticated.
@id("forbid-call-unauthenticated")
forbid (
  principal is Ironstone::Principal,
  action == Ironstone::Action::"callApi",
  resource is Ironstone::Route
)
when { !principal.authenticated };

// 403 — the consumer key is not valid, or is not subscribed to this API.
@id("forbid-call-key")
forbid (
  principal is Ironstone::Principal,
  action == Ironstone::Action::"callApi",
  resource is Ironstone::Route
)
when { !(context has consumerKeyValid && context.consumerKeyValid) };

@id("forbid-call-not-subscribed")
forbid (
  principal is Ironstone::Principal,
  action == Ironstone::Action::"callApi",
  resource is Ironstone::Route
)
when { !(context has subscribed && context.subscribed) };

// 426 — the route requires a post-quantum envelope (ML-KEM-768) and none came.
@id("forbid-call-missing-pq-envelope")
forbid (
  principal is Ironstone::Principal,
  action == Ironstone::Action::"callApi",
  resource is Ironstone::Route
)
when {
  resource.pqRequired &&
  !(context has pqEnvelope && context.pqEnvelope)
};

// 429 — outside the rate limit or the quota.
@id("forbid-call-over-limit")
forbid (
  principal is Ironstone::Principal,
  action == Ironstone::Action::"callApi",
  resource is Ironstone::Route
)
when { !(context has rateWithinLimit && context.rateWithinLimit) };

// ---------------------------------------------------------------------------
// Permits
// ---------------------------------------------------------------------------

// P1 — reading a tenant's own resources.
@id("permit-read-tenant-staff")
permit (
  principal is Ironstone::AdminUser,
  action == Ironstone::Action::"read",
  resource
)
when {
  resource has tenant &&
  principal.tenant == resource.tenant &&
  (principal.roles.contains("admin") ||
   principal.roles.contains("editor") ||
   principal.roles.contains("viewer") ||
   principal.roles.contains("auditor"))
};

// P2 — a read-scoped API key reads inside its own tenant only.
@id("permit-read-api-key")
permit (
  principal is Ironstone::ApiKey,
  action == Ironstone::Action::"read",
  resource
)
when {
  resource has tenant &&
  principal.tenant == resource.tenant &&
  (principal.scopes.contains("admin:read") || principal.scopes.contains("admin:*"))
};

// P3 — editing an API, its routes, its consumers: admin or editor — or a machine API key
// holding `admin:*` in its own tenant (no MFA: an API does not do MFA, see F5).
@id("permit-edit")
permit (
  principal,
  action == Ironstone::Action::"edit",
  resource
)
when {
  resource has tenant &&
  principal.tenant == resource.tenant &&
  (
    (principal is Ironstone::AdminUser &&
      (principal.roles.contains("admin") || principal.roles.contains("editor"))) ||
    (principal is Ironstone::ApiKey && principal.scopes.contains("admin:*"))
  )
};

// P4 — importing a spec, publishing, and managing identity objects: a human admin (with MFA,
// F5), or a machine API key with the `admin:*` scope in its own tenant (F3 for expiry).
@id("permit-admin-actions")
permit (
  principal,
  action in [
    Ironstone::Action::"importSpec",
    Ironstone::Action::"publish",
    Ironstone::Action::"manageIdentity"
  ],
  resource
)
when {
  resource has tenant &&
  principal.tenant == resource.tenant &&
  (
    (principal is Ironstone::AdminUser && principal.roles.contains("admin")) ||
    (principal is Ironstone::ApiKey && principal.scopes.contains("admin:*"))
  )
};

// P5 — the human deploying: admin, with MFA (F5) and a reason (F6).
@id("permit-deploy-admin")
permit (
  principal is Ironstone::AdminUser,
  action == Ironstone::Action::"deploy",
  resource is Ironstone::Release
)
when {
  principal.tenant == resource.tenant &&
  principal.roles.contains("admin")
};

// P6 — the CI key deploying: same tenant, deploy scope (F8), active (F3).
@id("permit-deploy-api-key")
permit (
  principal is Ironstone::ApiKey,
  action == Ironstone::Action::"deploy",
  resource is Ironstone::Release
)
when {
  principal.tenant == resource.tenant &&
  (principal.scopes.contains("deploy") || principal.scopes.contains("admin:*"))
};

// P7 — rollback is a deployment with an older document, so the same people.
@id("permit-rollback")
permit (
  principal is Ironstone::AdminUser,
  action == Ironstone::Action::"rollback",
  resource is Ironstone::Release
)
when {
  principal.tenant == resource.tenant &&
  principal.roles.contains("admin")
};

// P8 — rotating the post-quantum identity needs the seed: one admin, MFA, seed
// in hand (no shared key, no automation).
@id("permit-rotate-key")
permit (
  principal is Ironstone::AdminUser,
  action == Ironstone::Action::"rotateKey",
  resource is Ironstone::Tenant
)
when {
  principal.tenant == resource.tenant &&
  principal.roles.contains("admin") &&
  context has holdsSeed &&
  context.holdsSeed
};

// P9 — a signed export is the provisioning document under the PQ identity.
@id("permit-export-signed")
permit (
  principal is Ironstone::AdminUser,
  action == Ironstone::Action::"exportSigned",
  resource is Ironstone::Api
)
when {
  principal.tenant == resource.tenant &&
  principal.roles.contains("admin")
};

// P10 — the audit ledger is readable by the auditor and by an admin.
@id("permit-read-audit")
permit (
  principal is Ironstone::AdminUser,
  action == Ironstone::Action::"readAudit",
  resource
)
when {
  resource has tenant &&
  principal.tenant == resource.tenant &&
  (principal.roles.contains("auditor") || principal.roles.contains("admin"))
};

// P11 — platform admin: the only role that crosses a tenant boundary, and only
// accounting for itself (a ticket in the context, written to the audit log).
@id("permit-platform-admin")
permit (
  principal is Ironstone::AdminUser,
  action,
  resource
)
when {
  principal.roles.contains("platform-admin") &&
  context has ticket &&
  context.ticket != ""
};

// P12 — break-glass read: cross-tenant read for a platform admin with a ticket.
@id("permit-break-glass-read")
permit (
  principal is Ironstone::AdminUser,
  action == Ironstone::Action::"read",
  resource
)
when {
  principal.roles.contains("platform-admin") &&
  context has breakGlass &&
  context.breakGlass &&
  context has ticket &&
  context.ticket != ""
};

// P13 — the runtime call: an authenticated principal in the route's tenant,
// inside the limit, with the envelope when the route demands one. F9 does the
// refusing; this is the only way to be allowed.
@id("permit-call-api")
permit (
  principal is Ironstone::Principal,
  action == Ironstone::Action::"callApi",
  resource is Ironstone::Route
)
when {
  principal.tenant == resource.tenant &&
  context has rateWithinLimit &&
  context.rateWithinLimit
};
