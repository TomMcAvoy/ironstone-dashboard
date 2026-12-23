//! The relationship half of the authorization model, held in this process.
//!
//! OpenFGA's model (`policies/openfga/model.fga`) is a relationship graph: *who is related to
//! what*. A real OpenFGA is a service; until one is running in the estate, this module implements
//! the same model over the store's `tuples` table with the same semantics for the subset the dashboard uses
//! (`tenant`, `api`, `route`, `consumer`, `release`, `team`) so the two halves of rule 9 —
//! relationships here, conditions in Cedar — can both be evaluated and both be tested offline.
//!
//! The semantics are OpenFGA's:
//!
//! * a relation is **direct** (`(user:anne, admin, tenant:acme)`) or **derived** from another
//!   relation on the same object (`admin` implies `member`), or **derived through a parent**
//!   (`api:viewer` through `tenant->member` on the parent tuple `(tenant:acme, tenant, api:pets)`);
//! * a userset is allowed: `team:sre#member` as the user, resolved through `team`'s member list;
//! * a check that finds no path is a denial. There is no "error" in a local graph, but a check
//!   against an unreachable *remote* OpenFGA would be one, and would deny the same way.

use std::collections::HashSet;

use crate::Error;
use crate::store::Store;

/// The relations each object type defines. Direct tuples, implications on the same object, and
/// the parent relation + parent relation that derives them (OpenFGA's `tenant->member`).
struct TypeDef {
    name: &'static str,
    relations: &'static [RelationDef],
}

struct RelationDef {
    name: &'static str,
    /// The relations on the same object that imply this one (a user with any of them has this).
    implied_by: &'static [&'static str],
    /// `(relation_on_parent, parent_type)` for `tenant->member` style derivations.
    via: &'static [(&'static str, &'static str)],
}

const TYPES: &[TypeDef] = &[
    TypeDef {
        name: "team",
        relations: &[RelationDef { name: "member", implied_by: &[], via: &[] }],
    },
    TypeDef {
        name: "tenant",
        relations: &[
            RelationDef { name: "owner", implied_by: &[], via: &[] },
            RelationDef { name: "admin", implied_by: &["owner"], via: &[] },
            RelationDef { name: "member", implied_by: &["admin"], via: &[] },
            RelationDef { name: "auditor", implied_by: &["owner"], via: &[] },
        ],
    },
    TypeDef {
        name: "api",
        relations: &[
            // "implied_by" reads: a user with one of these also has this relation. An editor can
            // view; a viewer is not an editor.
            RelationDef {
                name: "viewer",
                implied_by: &["editor", "publisher", "deployer"],
                via: &[("member", "tenant")],
            },
            RelationDef { name: "editor", implied_by: &[], via: &[("admin", "tenant")] },
            RelationDef { name: "publisher", implied_by: &[], via: &[("admin", "tenant")] },
            RelationDef { name: "deployer", implied_by: &[], via: &[("admin", "tenant")] },
        ],
    },
    TypeDef {
        name: "route",
        relations: &[
            RelationDef { name: "viewer", implied_by: &[], via: &[("viewer", "api")] },
            RelationDef { name: "editor", implied_by: &[], via: &[("editor", "api")] },
        ],
    },
    TypeDef {
        name: "consumer",
        relations: &[
            RelationDef { name: "owner", implied_by: &[], via: &[("admin", "tenant")] },
            RelationDef { name: "viewer", implied_by: &["owner"], via: &[] },
        ],
    },
    TypeDef {
        name: "release",
        relations: &[
            RelationDef { name: "viewer", implied_by: &[], via: &[("viewer", "api")] },
            RelationDef { name: "deployer", implied_by: &[], via: &[("deployer", "api")] },
        ],
    },
];

fn type_of(object: &str) -> &str {
    object.split(':').next().unwrap_or(object)
}

fn def_for(type_name: &str) -> Option<&'static TypeDef> {
    TYPES.iter().find(|t| t.name == type_name)
}

fn relation_def(type_name: &str, relation: &str) -> Option<&'static RelationDef> {
    def_for(type_name)?
        .relations
        .iter()
        .find(|r| r.name == relation)
}

/// One relationship tuple: "user:anne is admin of tenant:acme".
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Tuple {
    pub user: String,
    pub relation: String,
    pub object: String,
}

/// The relationship store: tuples in the same database as everything else, so a backup is one
/// file (or one database) and the audit is one transaction.
#[derive(Debug, Clone)]
pub struct Relations {
    tuples: Vec<Tuple>,
}

impl Relations {
    pub fn empty() -> Relations {
        Relations { tuples: Vec::new() }
    }

    pub fn from_tuples(tuples: Vec<Tuple>) -> Relations {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for t in tuples {
            let key = format!("{}|{}|{}", t.user, t.relation, t.object);
            if seen.insert(key) {
                out.push(t);
            }
        }
        Relations { tuples: out }
    }

    pub fn load(store: &Store) -> Result<Relations, Error> {
        let tuples = store.query("SELECT subject, relation, object FROM tuples", &[], |r| {
            Ok(Tuple {
                user: r.text(0)?,
                relation: r.text(1)?,
                object: r.text(2)?,
            })
        })?;
        Ok(Relations::from_tuples(tuples))
    }

    pub fn write(&mut self, store: &Store, tuple: &Tuple) -> Result<bool, Error> {
        // `INSERT OR IGNORE` is SQLite; `ON CONFLICT DO NOTHING` (no target needed) is the
        // spelling both backends accept.
        let n = store.exec(
            "INSERT INTO tuples (subject, relation, object) VALUES (?1,?2,?3) ON CONFLICT DO NOTHING",
            &[
                tuple.user.as_str().into(),
                tuple.relation.as_str().into(),
                tuple.object.as_str().into(),
            ],
        )?;
        if n > 0 {
            self.tuples.push(tuple.clone());
            Ok(true)
        } else {
            Ok(false)
        }
    }

    pub fn delete(&mut self, store: &Store, tuple: &Tuple) -> Result<bool, Error> {
        let n = store.exec(
            "DELETE FROM tuples WHERE subject = ?1 AND relation = ?2 AND object = ?3",
            &[
                tuple.user.as_str().into(),
                tuple.relation.as_str().into(),
                tuple.object.as_str().into(),
            ],
        )?;
        self.tuples.retain(|t| t != tuple);
        Ok(n > 0)
    }

    pub fn all(&self) -> &[Tuple] {
        &self.tuples
    }

    pub fn len(&self) -> usize {
        self.tuples.len()
    }

    pub fn is_empty(&self) -> bool {
        self.tuples.is_empty()
    }

    /// OpenFGA's `Check`: is `user` related to `object` by `relation`?
    ///
    /// Recursive through implications and parents, with a visited set so a cycle in the tuples
    /// cannot loop forever. No path is `false` — and a refusal.
    pub fn check(&self, user: &str, relation: &str, object: &str) -> bool {
        let mut visited = HashSet::new();
        self.check_inner(user, relation, object, &mut visited)
    }

    fn check_inner(
        &self,
        user: &str,
        relation: &str,
        object: &str,
        visited: &mut HashSet<String>,
    ) -> bool {
        let key = format!("{user}|{relation}|{object}");
        if !visited.insert(key) {
            return false;
        }
        let type_name = type_of(object);
        let Some(def) = relation_def(type_name, relation) else {
            return false;
        };

        // 1. A direct tuple, for this user or for a team the user is a member of.
        for t in &self.tuples {
            if t.relation == relation && t.object == object {
                if t.user == user {
                    return true;
                }
                if let Some(team) = t.user.strip_suffix("#member") {
                    if self.check_inner(user, "member", team, visited) {
                        return true;
                    }
                }
            }
        }

        // 2. A relation on the same object that implies this one (admin implies member).
        for implied in def.implied_by {
            if self.check_inner(user, implied, object, visited) {
                return true;
            }
        }

        // 3. A relation derived through a parent tuple (api:viewer through tenant->member).
        for (parent_relation, parent_type) in def.via {
            for t in &self.tuples {
                if t.object == object && type_of(&t.user) == *parent_type {
                    if self.check_inner(user, parent_relation, &t.user, visited) {
                        return true;
                    }
                }
            }
        }

        false
    }

    /// Every relation `user` has on `object` — for the `/authz` page and for an audit line that
    /// says *which* relationship allowed the change.
    pub fn relations_for(&self, user: &str, object: &str) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(def) = def_for(type_of(object)) {
            for r in def.relations {
                if self.check(user, r.name, object) {
                    out.push(r.name.to_string());
                }
            }
        }
        out
    }

    /// The objects of one type the user is related to by a relation — the list a page needs
    /// ("the tenants I administer").
    pub fn objects_for(&self, user: &str, relation: &str, type_name: &str) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for t in &self.tuples {
            if type_of(&t.object) == type_name
                && self.check(user, relation, &t.object)
                && !out.contains(&t.object)
            {
                out.push(t.object.clone());
            }
        }
        out.sort();
        out
    }
}

/// The tuple that says "this API belongs to this tenant" — the parent link `api:viewer` derives
/// through. Written whenever an API is saved.
pub fn api_belongs_to(api_id: &str, tenant: &str) -> Tuple {
    Tuple {
        user: format!("tenant:{tenant}"),
        relation: "tenant".to_string(),
        object: format!("api:{api_id}"),
    }
}

pub fn consumer_belongs_to(consumer_id: &str, tenant: &str) -> Tuple {
    Tuple {
        user: format!("tenant:{tenant}"),
        relation: "tenant".to_string(),
        object: format!("consumer:{consumer_id}"),
    }
}

/// "user:anne is admin of tenant:acme" — seeded from the console user's roles.
pub fn user_is(user: &str, relation: &str, object: &str) -> Tuple {
    Tuple {
        user: format!("user:{user}"),
        relation: relation.to_string(),
        object: object.to_string(),
    }
}

/// True when a tuple exists (used by the seeding to stay idempotent).
pub fn has_tuple(store: &Store, tuple: &Tuple) -> Result<bool, Error> {
    let found = store.query_opt(
        "SELECT 1 FROM tuples WHERE subject = ?1 AND relation = ?2 AND object = ?3",
        &[
            tuple.user.as_str().into(),
            tuple.relation.as_str().into(),
            tuple.object.as_str().into(),
        ],
        |r| r.i64(0),
    )?;
    Ok(found.is_some())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rel(tuples: &[(&str, &str, &str)]) -> Relations {
        Relations::from_tuples(
            tuples
                .iter()
                .map(|(u, r, o)| Tuple {
                    user: u.to_string(),
                    relation: r.to_string(),
                    object: o.to_string(),
                })
                .collect(),
        )
    }

    #[test]
    fn a_direct_tuple_allows_and_nothing_else_does() {
        let r = rel(&[("user:anne", "admin", "tenant:acme")]);
        assert!(r.check("user:anne", "admin", "tenant:acme"));
        assert!(!r.check("user:bob", "admin", "tenant:acme"));
        assert!(!r.check("user:anne", "admin", "tenant:globex"));
    }

    #[test]
    fn admin_implies_member_but_not_the_other_way_round() {
        let r = rel(&[("user:anne", "admin", "tenant:acme"), ("user:bob", "member", "tenant:acme")]);
        assert!(r.check("user:anne", "member", "tenant:acme"));
        assert!(!r.check("user:bob", "admin", "tenant:acme"));
    }

    #[test]
    fn a_team_membership_gives_the_relation_to_every_member() {
        let r = rel(&[
            ("team:sre#member", "admin", "tenant:acme"),
            ("user:dave", "member", "team:sre"),
        ]);
        assert!(r.check("user:dave", "admin", "tenant:acme"));
        assert!(!r.check("user:erin", "admin", "tenant:acme"));
    }

    #[test]
    fn an_api_derives_viewer_and_editor_through_its_tenant() {
        let r = rel(&[
            ("tenant:acme", "tenant", "api:pets"),
            ("user:anne", "admin", "tenant:acme"),
            ("user:erin", "member", "tenant:acme"),
        ]);
        assert!(r.check("user:anne", "viewer", "api:pets"), "admin implies member implies viewer");
        assert!(r.check("user:anne", "editor", "api:pets"));
        assert!(r.check("user:anne", "deployer", "api:pets"));
        assert!(r.check("user:erin", "viewer", "api:pets"));
        assert!(!r.check("user:erin", "editor", "api:pets"), "a member is not an editor");
        assert!(!r.check("user:anne", "viewer", "api:other"), "no tuple for api:other");
    }

    #[test]
    fn a_route_and_a_release_inherit_from_their_api() {
        let r = rel(&[
            ("tenant:acme", "tenant", "api:pets"),
            ("user:anne", "admin", "tenant:acme"),
            ("api:pets", "api", "route:GET:/pets"),
            ("api:pets", "api", "release:pets#3"),
        ]);
        assert!(r.check("user:anne", "viewer", "route:GET:/pets"));
        assert!(r.check("user:anne", "editor", "route:GET:/pets"));
        assert!(r.check("user:anne", "viewer", "release:pets#3"));
        assert!(r.check("user:anne", "deployer", "release:pets#3"));
    }

    #[test]
    fn a_consumer_is_owned_through_the_tenant_or_directly() {
        let r = rel(&[
            ("tenant:acme", "tenant", "consumer:rag"),
            ("user:anne", "admin", "tenant:acme"),
            ("user:erin", "owner", "consumer:rag"),
        ]);
        assert!(r.check("user:anne", "owner", "consumer:rag"));
        assert!(r.check("user:erin", "viewer", "consumer:rag"), "owner implies viewer");
        assert!(!r.check("user:erin", "owner", "consumer:other"));
    }

    #[test]
    fn a_cycle_in_the_tuples_terminates_and_denies() {
        // a team whose membership runs through a relation on the same object
        let r = rel(&[
            ("team:a#member", "member", "team:a"),
            ("user:anne", "member", "team:a"),
        ]);
        assert!(r.check("user:anne", "member", "team:a"));
        assert!(!r.check("user:bob", "member", "team:a"));
    }

    #[test]
    fn relations_for_lists_what_the_user_has() {
        let r = rel(&[
            ("tenant:acme", "tenant", "api:pets"),
            ("user:anne", "admin", "tenant:acme"),
        ]);
        let got = r.relations_for("user:anne", "api:pets");
        assert!(got.contains(&"viewer".to_string()), "{got:?}");
        assert!(got.contains(&"editor".to_string()), "{got:?}");
        assert!(got.contains(&"publisher".to_string()), "{got:?}");
        assert!(got.contains(&"deployer".to_string()), "{got:?}");
    }

    #[test]
    fn objects_for_lists_the_tenants_a_user_administers() {
        let r = rel(&[
            ("user:anne", "admin", "tenant:acme"),
            ("user:anne", "member", "tenant:globex"),
        ]);
        assert_eq!(r.objects_for("user:anne", "admin", "tenant"), vec!["tenant:acme".to_string()]);
        assert_eq!(
            r.objects_for("user:anne", "member", "tenant"),
            vec!["tenant:acme".to_string(), "tenant:globex".to_string()]
        );
    }

    #[test]
    fn duplicate_tuples_collapse() {
        let r = rel(&[
            ("user:anne", "admin", "tenant:acme"),
            ("user:anne", "admin", "tenant:acme"),
        ]);
        assert_eq!(r.len(), 1);
    }

    #[test]
    fn tuples_round_trip_through_the_store_and_can_be_deleted() {
        let store = Store::open_in_memory().expect("in-memory store");

        // An empty graph loads, is empty, and says so.
        let mut r = Relations::load(&store).expect("load empty");
        assert!(r.is_empty());
        assert_eq!(r.all().len(), 0);
        assert!(Relations::empty().is_empty());

        // write inserts once; a duplicate is ignored and reports false.
        let t = user_is("anne@example.test", "admin", "tenant:acme");
        assert!(r.write(&store, &t).expect("write"));
        assert!(!r.write(&store, &t).expect("write duplicate"));
        assert!(has_tuple(&store, &t).expect("has_tuple"));
        assert_eq!(r.all().len(), 1);

        // A second graph loads the same tuple back from the table (the row mapping loop).
        let loaded = Relations::load(&store).expect("load one");
        assert_eq!(loaded.len(), 1);
        assert!(loaded.check(&t.user, "admin", "tenant:acme"));
        assert!(has_tuple(&store, &t).unwrap());

        // delete removes it from the table and from memory, and reports false the second time.
        assert!(r.delete(&store, &t).expect("delete"));
        assert!(!r.delete(&store, &t).expect("delete again"));
        assert!(!has_tuple(&store, &t).unwrap());
        assert!(r.is_empty());
        assert!(!r.check(&t.user, "admin", "tenant:acme"), "a deleted tuple grants nothing");

        // consumer_belongs_to is tenant -> consumer, like api_belongs_to.
        let c = consumer_belongs_to("c-acme", "acme");
        assert_eq!(c.user, "tenant:acme");
        assert_eq!(c.relation, "tenant");
        assert_eq!(c.object, "consumer:c-acme");
    }

    #[test]
    fn an_unknown_type_or_relation_is_refused_not_guessed() {
        let r = rel(&[("user:anne", "admin", "tenant:acme")]);
        // no such object type, and no such relation on a known type: both are a plain false.
        assert!(!r.check("user:anne", "admin", "spaceship:enterprise"));
        assert!(!r.check("user:anne", "nonsense", "tenant:acme"));
        // a cycle in the tuples must terminate (visited set), not recurse forever.
        let cyclic = rel(&[
            ("user:anne", "member", "tenant:acme"),
            ("tenant:acme", "parent", "tenant:loop"),
            ("tenant:loop", "parent", "tenant:acme"),
        ]);
        let _ = cyclic.check("user:anne", "member", "tenant:loop");
    }
}
