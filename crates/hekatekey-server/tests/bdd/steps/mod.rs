pub mod agents_ops;
pub mod auth_rbac;
pub mod oauth_oidc;

use super::runner::StepRegistry;
use super::world::BddWorld;

pub fn register_all() -> StepRegistry<BddWorld> {
    let mut reg = StepRegistry::new();
    auth_rbac::register(&mut reg);
    oauth_oidc::register(&mut reg);
    agents_ops::register(&mut reg);
    reg
}
