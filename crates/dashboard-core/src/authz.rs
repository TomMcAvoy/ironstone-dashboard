//! Cedar authorization for the dashboard's own changes.
//!
//! The policy set is the shared one (`policies/cedar/policy.cedar`, copied verbatim from
//! `ironstone-gateway-core/plans/authz/cedar/gateway.cedar`), compiled in with the schema. Cedar
//! is a pure evaluator — no network, no store — so the decision is a function of the request,
//! which is what makes it testable offline and what makes the estate's rule 9 clause 3
//! ("a failed authorization is a denial") enforceable rather than aspirational:
//!
//! * `ALLOW` — the only allow.
//! * `DENY` — a policy said no; the ids of the deciding policies are kept for the audit line.
//! * `ERROR` — the request could not be built or evaluated (bad schema, missing entity, an
//!   unparseable principal). **Still a denial**, and labelled differently so an operator can
//!   tell a policy problem from a bug.
//!
//! The mode is `would_deny` until somebody has read the report: `IRONSTONE_AUTHZ_MODE` (or the
//! `authz.mode` setting) is `would_deny` by default and `enforce` to block. That is the
//! dual-run the checklist asks for, not a flag that quietly turns authorization off — in
//! `would_deny` the decision is still made and still recorded.

use std::str::FromStr;
use std::sync::OnceLock;

use cedar_policy::{Authorizer, Context, Decision as CedarDecision, Entities, EntityUid, PolicySet, Request, Schema};
use serde_json::{json, Value};

/// The shared policy set, compiled in. Copied from
/// `ironstone-gateway-core/plans/authz/cedar/gateway.cedar` — never edited here.
pub const POLICY_TEXT: &str = include_str!("../../../policies/cedar/policy.cedar");
/// The shared schema, compiled in.
pub const SCHEMA_TEXT: &str = include_str!("../../../policies/cedar/schema.cedarschema");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Allow,
    Deny,
    Error,
}

/// The result of one authorization decision, in the shape the audit line wants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    pub outcome: Outcome,
    /// The `@id`s of the Cedar policies that decided it (the forbids, when it is a deny).
    pub policy_ids: Vec<String>,
    pub detail: String,
}

impl Decision {
    pub fn is_allow(&self) -> bool {
        self.outcome == Outcome::Allow
    }

    pub fn outcome_str(&self) -> &'static str {
        match self.outcome {
            Outcome::Allow => "allow",
            Outcome::Deny => "deny",
            Outcome::Error => "error",
        }
    }

    pub fn error(reason: impl Into<String>) -> Decision {
        Decision {
            outcome: Outcome::Error,
            policy_ids: Vec::new(),
            detail: reason.into(),
        }
    }

    /// The audit fragment: `authz.decision=deny policy=forbid-deploy-without-reason`.
    pub fn audit(&self) -> String {
        let policies = if self.policy_ids.is_empty() {
            "policy=-".to_string()
        } else {
            format!("policy={}", self.policy_ids.join(","))
        };
        format!("authz.decision={} {} — {}", self.outcome_str(), policies, self.detail)
    }
}

/// Who is making the change. Until the console has a sign-in this is the literal `dashboard`
/// with roles and MFA from settings — which is the honest state, and the reason the mode starts
/// at `would_deny`.
#[derive(Debug, Clone)]
pub struct Actor {
    pub name: String,
    pub roles: Vec<String>,
    pub mfa: bool,
    pub active: bool,
}

impl Actor {
    pub fn console(roles: &str, mfa: bool) -> Actor {
        Actor {
            name: "dashboard".to_string(),
            roles: roles
                .split(',')
                .map(|r| r.trim().to_string())
                .filter(|r| !r.is_empty())
                .collect(),
            mfa,
            active: true,
        }
    }
}

/// The tenant the change happens in, and the attributes Cedar reads from it.
#[derive(Debug, Clone)]
pub struct TenantRef {
    pub slug: String,
    pub status: String,
    pub plan: String,
}

impl TenantRef {
    pub fn active(slug: &str) -> TenantRef {
        TenantRef {
            slug: slug.to_string(),
            status: "Active".to_string(),
            plan: "Business".to_string(),
        }
    }
}

/// The API the change is about.
#[derive(Debug, Clone)]
pub struct ApiRef {
    pub id: String,
    pub tenant: String,
    pub status: String,
    pub base_path: String,
    pub upstream: String,
    pub routes: usize,
}

/// The release being deployed.
#[derive(Debug, Clone)]
pub struct ReleaseRef {
    pub api_id: String,
    pub tenant: String,
    pub version: i64,
    pub sha256: String,
    pub reason: String,
}

/// The request context for a deployment.
#[derive(Debug, Clone)]
pub struct DeployContext {
    pub mfa: bool,
    pub reason: String,
    pub environment: String,
    pub approved: bool,
    pub in_change_window: bool,
}

impl DeployContext {
    /// The dashboard's default: staging, no approval needed, reason from the caller.
    pub fn staging(mfa: bool, reason: &str) -> DeployContext {
        DeployContext {
            mfa,
            reason: reason.to_string(),
            environment: "staging".to_string(),
            approved: true,
            in_change_window: true,
        }
    }
}

fn engine() -> &'static (PolicySet, Schema) {
    static ENGINE: OnceLock<(PolicySet, Schema)> = OnceLock::new();
    // Both are `include_str!`d at build time, so a parse failure is a defect in the repository and
    // not a runtime condition: it panics once, loudly, rather than turning every decision into an
    // `Error` denial. `authz::tests::the_shared_policy_set_loads_and_names_its_policies` asserts
    // that both parse.
    ENGINE.get_or_init(|| {
        let (schema, _warnings) =
            Schema::from_cedarschema_str(SCHEMA_TEXT).expect("the compiled-in Cedar schema parses");
        let policies =
            PolicySet::from_str(POLICY_TEXT).expect("the compiled-in Cedar policy set parses");
        (policies, schema)
    })
}

/// The ids of every policy in the compiled set — what `/authz` lists so an operator can see the
/// rules that are actually loaded, not the ones in a document.
pub fn policy_ids() -> Vec<String> {
    let (policies, _) = engine();
    let mut ids: Vec<String> = policies.policies().map(label).collect();
    ids.sort();
    ids
}

/// The name a policy is known by in the audit line: its `@id("…")` annotation, or its generated
/// id (`policy7`) when it has none. Cedar's `Policy::id()` is generated, not the annotation.
fn label(policy: &cedar_policy::Policy) -> String {
    policy
        .annotation("id")
        .map(|s| s.to_string())
        .unwrap_or_else(|| policy.id().to_string())
}

/// As [`label`], for a policy id reported in an authorization response.
fn label_of(policies: &PolicySet, id: &cedar_policy::PolicyId) -> String {
    policies
        .annotation(id, "id")
        .map(|s| s.to_string())
        .unwrap_or_else(|| id.to_string())
}

fn tenant_entity(t: &TenantRef) -> Value {
    json!({
        "uid": { "type": "Ironstone::Tenant", "id": t.slug },
        "attrs": {
            "tenant": t.slug,
            "status": t.status,
            "plan": t.plan,
            "maxRoutes": 1000,
            "rateLimitRps": 1000,
        },
        "parents": [],
    })
}

fn api_entity(a: &ApiRef) -> Value {
    json!({
        "uid": { "type": "Ironstone::Api", "id": a.id },
        "attrs": {
            "tenant": a.tenant,
            "status": a.status,
            "basePath": a.base_path,
            "upstream": a.upstream,
            "routes": a.routes,
        },
        "parents": [ { "type": "Ironstone::Tenant", "id": a.tenant } ],
    })
}

fn release_entity(r: &ReleaseRef) -> Value {
    json!({
        "uid": { "type": "Ironstone::Release", "id": format!("{}#{}", r.api_id, r.version) },
        "attrs": {
            "tenant": r.tenant,
            "version": r.version,
            "sha256": r.sha256,
            "reason": r.reason,
        },
        "parents": [ { "type": "Ironstone::Api", "id": r.api_id } ],
    })
}

fn uid(text: &str) -> Result<EntityUid, String> {
    EntityUid::from_str(text).map_err(|e| format!("entity uid `{text}`: {e}"))
}

/// The one place a Cedar decision is made. Anything that cannot be built or evaluated is an
/// `Error`, which is a denial.
fn evaluate(action: &str, principal: &str, resource: &str, entities: Value, context: Value) -> Decision {
    let (policies, schema) = engine();
    let action_uid = match uid(action) {
        Ok(u) => u,
        Err(e) => return Decision::error(e),
    };
    let principal_uid = match uid(principal) {
        Ok(u) => u,
        Err(e) => return Decision::error(e),
    };
    let resource_uid = match uid(resource) {
        Ok(u) => u,
        Err(e) => return Decision::error(e),
    };
    let context = match Context::from_json_value(context, Some((schema, &action_uid))) {
        Ok(c) => c,
        Err(e) => return Decision::error(format!("cedar context: {e}")),
    };
    let entities = match Entities::from_json_value(entities, Some(schema)) {
        Ok(e) => e,
        Err(e) => return Decision::error(format!("cedar entities: {e:?}")),
    };
    let request = match Request::new(principal_uid, action_uid, resource_uid, context, Some(schema)) {
        Ok(r) => r,
        Err(e) => return Decision::error(format!("cedar request: {e}")),
    };
    let response = Authorizer::new().is_authorized(&request, policies, &entities);
    let policy_ids: Vec<String> = response
        .diagnostics()
        .reason()
        .map(|id| label_of(policies, id))
        .collect();
    match response.decision() {
        CedarDecision::Allow => Decision {
            outcome: Outcome::Allow,
            policy_ids,
            detail: "allowed by Cedar".to_string(),
        },
        CedarDecision::Deny => Decision {
            outcome: Outcome::Deny,
            policy_ids: policy_ids.clone(),
            detail: if policy_ids.is_empty() {
                "no permit applies".to_string()
            } else {
                format!("denied by {}", policy_ids.join(", "))
            },
        },
    }
}

/// Authorize a deployment. `resource` is the release being deployed.
pub fn deploy(
    actor: &Actor,
    tenant: &TenantRef,
    api: &ApiRef,
    api_tenant: &str,
    release: &ReleaseRef,
    ctx: &DeployContext,
) -> Decision {
    let release_id = format!("{}#{}", release.api_id, release.version);
    let entities = json!([
        admin_user_for(actor, api_tenant),
        tenant_entity(tenant),
        api_entity(api),
        release_entity(release),
    ]);
    let context = json!({
        "tenant": api_tenant,
        "tenantStatus": tenant.status,
        "mfa": ctx.mfa,
        "reason": ctx.reason,
        "environment": ctx.environment,
        "approved": ctx.approved,
        "inChangeWindow": ctx.in_change_window,
    });
    evaluate(
        r#"Ironstone::Action::"deploy""#,
        &format!(r#"Ironstone::AdminUser::"{}""#, actor.name),
        &format!(r#"Ironstone::Release::"{release_id}""#),
        entities,
        context,
    )
}

/// Authorize a rollback — the same act with an older document, so the same shape.
pub fn rollback(
    actor: &Actor,
    tenant: &TenantRef,
    api: &ApiRef,
    api_tenant: &str,
    release: &ReleaseRef,
    ctx: &DeployContext,
) -> Decision {
    let release_id = format!("{}#{}", release.api_id, release.version);
    let entities = json!([
        admin_user_for(actor, api_tenant),
        tenant_entity(tenant),
        api_entity(api),
        release_entity(release),
    ]);
    let context = json!({
        "tenant": api_tenant,
        "tenantStatus": tenant.status,
        "mfa": ctx.mfa,
        "reason": ctx.reason,
        "environment": ctx.environment,
    });
    evaluate(
        r#"Ironstone::Action::"rollback""#,
        &format!(r#"Ironstone::AdminUser::"{}""#, actor.name),
        &format!(r#"Ironstone::Release::"{release_id}""#),
        entities,
        context,
    )
}

/// Authorize reading an API (its page, its spec, its export).
pub fn read(actor: &Actor, tenant: &TenantRef, api: &ApiRef, api_tenant: &str) -> Decision {
    let entities = json!([
        admin_user_for(actor, api_tenant),
        tenant_entity(tenant),
        api_entity(api),
    ]);
    let context = json!({
        "tenant": api_tenant,
        "tenantStatus": tenant.status,
        "mfa": actor.mfa,
    });
    evaluate(
        r#"Ironstone::Action::"read""#,
        &format!(r#"Ironstone::AdminUser::"{}""#, actor.name),
        &format!(r#"Ironstone::Api::"{}""#, api.id),
        entities,
        context,
    )
}

/// Authorize an edit of an API: its policies, its upstream, a preset, a delete, a subscription.
pub fn edit(actor: &Actor, tenant: &TenantRef, api: &ApiRef, api_tenant: &str) -> Decision {
    let entities = json!([
        admin_user_for(actor, api_tenant),
        tenant_entity(tenant),
        api_entity(api),
    ]);
    let context = json!({
        "tenant": api_tenant,
        "tenantStatus": tenant.status,
        "mfa": actor.mfa,
    });
    evaluate(
        r#"Ironstone::Action::"edit""#,
        &format!(r#"Ironstone::AdminUser::"{}""#, actor.name),
        &format!(r#"Ironstone::Api::"{}""#, api.id),
        entities,
        context,
    )
}

/// Authorize publishing or unpublishing an API.
pub fn publish(actor: &Actor, tenant: &TenantRef, api: &ApiRef, api_tenant: &str) -> Decision {
    let entities = json!([
        admin_user_for(actor, api_tenant),
        tenant_entity(tenant),
        api_entity(api),
    ]);
    let context = json!({
        "tenant": api_tenant,
        "tenantStatus": tenant.status,
        "mfa": actor.mfa,
    });
    evaluate(
        r#"Ironstone::Action::"publish""#,
        &format!(r#"Ironstone::AdminUser::"{}""#, actor.name),
        &format!(r#"Ironstone::Api::"{}""#, api.id),
        entities,
        context,
    )
}

/// Authorize importing a spec (or cloning an API) into a tenant.
pub fn import_spec(actor: &Actor, tenant: &TenantRef, spec_sha256: &str) -> Decision {
    let entities = json!([
        admin_user_for(actor, &tenant.slug),
        tenant_entity(tenant),
    ]);
    let context = json!({
        "tenant": tenant.slug,
        "tenantStatus": tenant.status,
        "mfa": actor.mfa,
        "specSha256": spec_sha256,
    });
    evaluate(
        r#"Ironstone::Action::"importSpec""#,
        &format!(r#"Ironstone::AdminUser::"{}""#, actor.name),
        &format!(r#"Ironstone::Tenant::"{}""#, tenant.slug),
        entities,
        context,
    )
}

/// Authorize managing an identity object (a consumer, a key) in a tenant.
pub fn manage_identity(actor: &Actor, tenant: &TenantRef, object_kind: &str) -> Decision {
    let entities = json!([
        admin_user_for(actor, &tenant.slug),
        tenant_entity(tenant),
    ]);
    let context = json!({
        "tenant": tenant.slug,
        "tenantStatus": tenant.status,
        "mfa": actor.mfa,
        "objectKind": object_kind,
    });
    evaluate(
        r#"Ironstone::Action::"manageIdentity""#,
        &format!(r#"Ironstone::AdminUser::"{}""#, actor.name),
        &format!(r#"Ironstone::Tenant::"{}""#, tenant.slug),
        entities,
        context,
    )
}

/// Authorize a signed export (the provisioning document under the post-quantum identity).
pub fn export_signed(actor: &Actor, tenant: &TenantRef, api: &ApiRef, api_tenant: &str) -> Decision {
    let entities = json!([
        admin_user_for(actor, api_tenant),
        tenant_entity(tenant),
        api_entity(api),
    ]);
    let context = json!({
        "tenant": api_tenant,
        "tenantStatus": tenant.status,
        "mfa": actor.mfa,
    });
    evaluate(
        r#"Ironstone::Action::"exportSigned""#,
        &format!(r#"Ironstone::AdminUser::"{}""#, actor.name),
        &format!(r#"Ironstone::Api::"{}""#, api.id),
        entities,
        context,
    )
}

/// Authorize rotating the post-quantum identity — one admin, MFA, seed in hand.
pub fn rotate_key(actor: &Actor, tenant: &TenantRef, holds_seed: bool) -> Decision {
    let entities = json!([
        admin_user_for(actor, &tenant.slug),
        tenant_entity(tenant),
    ]);
    let context = json!({
        "tenant": tenant.slug,
        "tenantStatus": tenant.status,
        "mfa": actor.mfa,
        "holdsSeed": holds_seed,
    });
    evaluate(
        r#"Ironstone::Action::"rotateKey""#,
        &format!(r#"Ironstone::AdminUser::"{}""#, actor.name),
        &format!(r#"Ironstone::Tenant::"{}""#, tenant.slug),
        entities,
        context,
    )
}

/// The AdminUser entity with the tenant set — the cross-tenant forbid (F1) compares it to the
/// resource's tenant, so this is the attribute that makes the boundary real.
fn admin_user_for(actor: &Actor, tenant: &str) -> Value {
    json!({
        "uid": { "type": "Ironstone::AdminUser", "id": actor.name },
        "attrs": {
            "tenant": tenant,
            "roles": actor.roles,
            "mfaEnabled": actor.mfa,
            "active": actor.active,
        },
        "parents": [],
    })
}

/// `would_deny` or `enforce`, from `IRONSTONE_AUTHZ_MODE` or the `authz.mode` setting.
pub fn mode(setting: Option<&str>) -> Mode {
    let raw = std::env::var("IRONSTONE_AUTHZ_MODE")
        .ok()
        .or_else(|| setting.map(|s| s.to_string()))
        .unwrap_or_default();
    if raw.trim().eq_ignore_ascii_case("enforce") {
        Mode::Enforce
    } else {
        Mode::WouldDeny
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Decide, record, and let the change through. The dual-run.
    WouldDeny,
    /// Decide, record, and refuse a non-allow with 403.
    Enforce,
}

impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::WouldDeny => "would_deny",
            Mode::Enforce => "enforce",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn admin() -> Actor {
        Actor::console("admin", true)
    }

    fn tenant() -> TenantRef {
        TenantRef::active("acme")
    }

    fn api() -> ApiRef {
        ApiRef {
            id: "pets".into(),
            tenant: "acme".into(),
            status: "published".into(),
            base_path: "/v1".into(),
            upstream: "https://pets.internal".into(),
            routes: 4,
        }
    }

    fn release(version: i64, reason: &str) -> ReleaseRef {
        ReleaseRef {
            api_id: "pets".into(),
            tenant: "acme".into(),
            version,
            sha256: "a".repeat(64),
            reason: reason.to_string(),
        }
    }

    #[test]
    fn the_shared_policy_set_loads_and_names_its_policies() {
        let ids = policy_ids();
        assert!(ids.iter().any(|id| id == "forbid-deploy-without-reason"), "{ids:?}");
        assert!(ids.iter().any(|id| id == "permit-deploy-admin"), "{ids:?}");
        assert!(ids.iter().any(|id| id == "forbid-cross-tenant"), "{ids:?}");
        let forbids = ids.iter().filter(|id| id.starts_with("forbid-")).count();
        let permits = ids.iter().filter(|id| id.starts_with("permit-")).count();
        assert_eq!((forbids, permits), (14, 13), "{ids:?}");
    }

    #[test]
    fn an_admin_with_mfa_and_a_reason_may_deploy() {
        let d = deploy(
            &admin(),
            &tenant(),
            &api(),
            "acme",
            &release(3, "raise quota to 200"),
            &DeployContext::staging(true, "raise quota to 200"),
        );
        assert!(d.is_allow(), "{} — {:?}", d.audit(), d.policy_ids);
        assert!(d.policy_ids.iter().any(|p| p == "permit-deploy-admin"), "{:?}", d.policy_ids);
    }

    #[test]
    fn a_deploy_without_a_reason_is_denied_by_the_named_forbid() {
        let d = deploy(
            &admin(),
            &tenant(),
            &api(),
            "acme",
            &release(3, ""),
            &DeployContext::staging(true, ""),
        );
        assert_eq!(d.outcome, Outcome::Deny, "{}", d.audit());
        assert!(d.policy_ids.iter().any(|p| p == "forbid-deploy-without-reason"), "{:?}", d.policy_ids);
    }

    #[test]
    fn a_deploy_without_mfa_is_denied() {
        let d = deploy(
            &Actor::console("admin", false),
            &tenant(),
            &api(),
            "acme",
            &release(3, "raise quota to 200"),
            &DeployContext::staging(false, "raise quota to 200"),
        );
        assert_eq!(d.outcome, Outcome::Deny, "{}", d.audit());
        assert!(d.policy_ids.iter().any(|p| p == "forbid-write-without-mfa"), "{:?}", d.policy_ids);
    }

    #[test]
    fn a_viewer_may_not_deploy() {
        let d = deploy(
            &Actor::console("viewer", true),
            &tenant(),
            &api(),
            "acme",
            &release(3, "raise quota to 200"),
            &DeployContext::staging(true, "raise quota to 200"),
        );
        assert_eq!(d.outcome, Outcome::Deny, "{}", d.audit());
        assert!(d.policy_ids.iter().all(|p| p != "permit-deploy-admin"), "{:?}", d.policy_ids);
    }

    #[test]
    fn a_cross_tenant_api_is_denied_by_the_boundary_forbid() {
        let d = deploy(
            &admin(),
            &tenant(),
            &api(),
            "globex",
            &release(3, "raise quota to 200"),
            &DeployContext::staging(true, "raise quota to 200"),
        );
        assert_eq!(d.outcome, Outcome::Deny, "{}", d.audit());
        assert!(d.policy_ids.iter().any(|p| p == "forbid-cross-tenant"), "{:?}", d.policy_ids);
    }

    #[test]
    fn a_suspended_tenant_is_read_only() {
        let mut t = tenant();
        t.status = "Suspended".to_string();
        let d = deploy(
            &admin(),
            &t,
            &api(),
            "acme",
            &release(3, "raise quota to 200"),
            &DeployContext::staging(true, "raise quota to 200"),
        );
        assert_eq!(d.outcome, Outcome::Deny, "{}", d.audit());
        assert!(d.policy_ids.iter().any(|p| p == "forbid-inactive-tenant"), "{:?}", d.policy_ids);
    }

    #[test]
    fn a_production_deploy_needs_an_approval_and_a_window() {
        let mut ctx = DeployContext::staging(true, "raise quota to 200");
        ctx.environment = "prod".to_string();
        ctx.approved = false;
        let d = deploy(&admin(), &tenant(), &api(), "acme", &release(3, "raise quota to 200"), &ctx);
        assert_eq!(d.outcome, Outcome::Deny, "{}", d.audit());
        assert!(d.policy_ids.iter().any(|p| p == "forbid-prod-deploy-unapproved"), "{:?}", d.policy_ids);

        ctx.approved = true;
        ctx.in_change_window = false;
        let d = deploy(&admin(), &tenant(), &api(), "acme", &release(3, "raise quota to 200"), &ctx);
        assert_eq!(d.outcome, Outcome::Deny, "{}", d.audit());
        assert!(d.policy_ids.iter().any(|p| p == "forbid-prod-deploy-outside-window"), "{:?}", d.policy_ids);

        ctx.in_change_window = true;
        let d = deploy(&admin(), &tenant(), &api(), "acme", &release(3, "raise quota to 200"), &ctx);
        assert!(d.is_allow(), "{}", d.audit());
    }

    #[test]
    fn rollback_is_allowed_for_an_admin_and_denied_without_mfa() {
        let ok = rollback(
            &admin(),
            &tenant(),
            &api(),
            "acme",
            &release(4, "rollback to v3"),
            &DeployContext::staging(true, "rollback to v3"),
        );
        assert!(ok.is_allow(), "{}", ok.audit());
        let no_mfa = rollback(
            &Actor::console("admin", false),
            &tenant(),
            &api(),
            "acme",
            &release(4, "rollback to v3"),
            &DeployContext::staging(false, "rollback to v3"),
        );
        assert_eq!(no_mfa.outcome, Outcome::Deny, "{}", no_mfa.audit());
    }

    #[test]
    fn rotating_the_pq_key_needs_the_seed_in_hand() {
        let ok = rotate_key(&admin(), &tenant(), true);
        assert!(ok.is_allow(), "{}", ok.audit());
        let no_seed = rotate_key(&admin(), &tenant(), false);
        assert_eq!(no_seed.outcome, Outcome::Deny, "{}", no_seed.audit());
        assert!(no_seed.audit().starts_with("authz.decision=deny"), "{}", no_seed.audit());
    }

    #[test]
    fn reading_an_api_is_allowed_for_staff_and_denied_to_no_role_at_all() {
        let ok = read(&Actor::console("viewer", true), &tenant(), &api(), "acme");
        assert!(ok.is_allow(), "{}", ok.audit());
        let nobody = read(&Actor::console("", true), &tenant(), &api(), "acme");
        assert_eq!(nobody.outcome, Outcome::Deny, "{}", nobody.audit());
    }

    #[test]
    fn editing_and_publishing_an_api_need_an_admin_and_are_denied_to_a_viewer() {
        let ok_edit = edit(&admin(), &tenant(), &api(), "acme");
        assert!(ok_edit.is_allow(), "{}", ok_edit.audit());
        let ok_pub = publish(&admin(), &tenant(), &api(), "acme");
        assert!(ok_pub.is_allow(), "{}", ok_pub.audit());
        let viewer = Actor::console("viewer", true);
        assert!(!edit(&viewer, &tenant(), &api(), "acme").is_allow());
        assert!(!publish(&viewer, &tenant(), &api(), "acme").is_allow());
        let no_mfa = Actor::console("admin", false);
        assert!(!edit(&no_mfa, &tenant(), &api(), "acme").is_allow());
    }

    #[test]
    fn managing_identity_objects_needs_an_admin() {
        let ok = manage_identity(&admin(), &tenant(), "consumer");
        assert!(ok.is_allow(), "{}", ok.audit());
        let viewer = manage_identity(&Actor::console("viewer", true), &tenant(), "consumer");
        assert_eq!(viewer.outcome, Outcome::Deny, "{}", viewer.audit());
    }

    #[test]
    fn importing_a_spec_needs_an_admin_with_mfa_in_the_same_tenant() {
        let ok = import_spec(&admin(), &tenant(), "sha");
        assert!(ok.is_allow(), "{}", ok.audit());
        let viewer = import_spec(&Actor::console("viewer", true), &tenant(), "sha");
        assert_eq!(viewer.outcome, Outcome::Deny, "{}", viewer.audit());
        let no_mfa = import_spec(&Actor::console("admin", false), &tenant(), "sha");
        assert_eq!(no_mfa.outcome, Outcome::Deny, "{}", no_mfa.audit());
    }

    #[test]
    fn a_signed_export_needs_an_admin_with_mfa() {
        let ok = export_signed(&admin(), &tenant(), &api(), "acme");
        assert!(ok.is_allow(), "{}", ok.audit());
        let viewer = export_signed(&Actor::console("viewer", true), &tenant(), &api(), "acme");
        assert_eq!(viewer.outcome, Outcome::Deny, "{}", viewer.audit());
    }

    #[test]
    fn an_unbuildable_request_is_an_error_and_still_a_denial() {
        // an empty principal id produces an invalid entity uid, and a malformed request must not
        // fall through to an allow
        let broken = deploy(
            &Actor { name: "bad\"name".into(), roles: vec!["admin".into()], mfa: true, active: true },
            &tenant(),
            &api(),
            "acme",
            &release(3, "raise quota to 200"),
            &DeployContext::staging(true, "raise quota to 200"),
        );
        assert!(!broken.is_allow(), "{}", broken.audit());
        assert!(matches!(broken.outcome, Outcome::Error | Outcome::Deny), "{:?}", broken.outcome);
    }

    #[test]
    fn the_mode_defaults_to_would_deny() {
        assert_eq!(mode(None), Mode::WouldDeny);
        assert_eq!(mode(Some("enforce")), Mode::Enforce);
        assert_eq!(mode(Some("ENFORCE")), Mode::Enforce);
        assert_eq!(mode(Some("whatever")), Mode::WouldDeny);
    }

    #[test]
    fn the_audit_line_carries_the_decision_and_the_policy_id() {
        let d = deploy(
            &admin(),
            &tenant(),
            &api(),
            "acme",
            &release(3, ""),
            &DeployContext::staging(true, ""),
        );
        let line = d.audit();
        assert!(line.starts_with("authz.decision=deny policy="), "{line}");
        assert!(line.contains("forbid-deploy-without-reason"), "{line}");
    }

    #[test]
    fn the_error_outcome_renders_as_an_error_in_the_audit_line() {
        let d = Decision::error("cedar context: bad");
        assert_eq!(d.outcome_str(), "error");
        assert_eq!(d.audit(), "authz.decision=error policy=- — cedar context: bad");
        assert!(!d.is_allow());
    }

    #[test]
    fn a_policy_without_an_annotation_is_known_by_its_generated_id() {
        let bare = PolicySet::from_str("permit(principal, action, resource);").expect("policy");
        let annotated = PolicySet::from_str("@id(\"named\")\npermit(principal, action, resource);")
            .expect("policy");
        let p = bare.policies().next().expect("one policy");
        assert_eq!(label(p), p.id().to_string());
        let q = annotated.policies().next().expect("one policy");
        assert_eq!(label(q), "named");
        // the same fallback, reached through the policy ids a response reports
        assert_eq!(label_of(&bare, p.id()), p.id().to_string());
        assert_eq!(label_of(&annotated, q.id()), "named");
    }

    #[test]
    fn an_unbuildable_request_is_an_error_at_every_step() {
        let user = "Ironstone::AdminUser::\"a\"";
        let api = "Ironstone::Api::\"pets\"";
        let ok_action = "Ironstone::Action::\"deploy\"";
        // action, principal and resource must each be a valid entity uid
        let d = evaluate("not a uid", user, api, json!({}), json!({}));
        assert!(d.detail.contains("entity uid"), "{}", d.detail);
        let d = evaluate(ok_action, "not a uid", api, json!({}), json!({}));
        assert!(d.detail.contains("entity uid"), "{}", d.detail);
        let d = evaluate(ok_action, user, "not a uid", json!({}), json!({}));
        assert!(d.detail.contains("entity uid"), "{}", d.detail);

        // an action the schema does not declare cannot have its context built (or a request made)
        let bad_action = "Ironstone::Action::\"no-such-action\"";
        let d = evaluate(bad_action, user, api, json!({}), json!({}));
        assert_eq!(d.outcome, Outcome::Error, "{}", d.detail);
        assert!(d.detail.contains("cedar context") || d.detail.contains("cedar request"), "{}", d.detail);

        // entities must be an array of entity records in the schema's shape
        let rollback_action = "Ironstone::Action::\"rollback\"";
        let release = "Ironstone::Release::\"pets#3\"";
        let ctx = json!({
            "tenant": "acme", "tenantStatus": "Active", "mfa": true,
            "reason": "r", "environment": "staging"
        });
        let d = evaluate(rollback_action, user, release, json!({"not": "an array"}), ctx.clone());
        assert_eq!(d.outcome, Outcome::Error, "{}", d.detail);
        assert!(d.detail.contains("cedar entities"), "{}", d.detail);

        // a request whose principal or resource is not a type the schema knows
        let d = evaluate(rollback_action, "Ironstone::Ghost::\"a\"", release, json!([]), ctx.clone());
        assert_eq!(d.outcome, Outcome::Error, "{}", d.detail);
        assert!(d.detail.contains("cedar request"), "{}", d.detail);
        let d = evaluate(rollback_action, user, "Ironstone::Ghost::\"x\"", json!([]), ctx);
        assert_eq!(d.outcome, Outcome::Error, "{}", d.detail);
        assert!(d.detail.contains("cedar request"), "{}", d.detail);
    }
}
