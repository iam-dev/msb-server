use crate::Principal;

pub fn can_manage(principal: &Principal) -> bool {
    principal.admin
}

pub fn owns_or_admin(principal: &Principal, owner_id: &str) -> bool {
    principal.admin || principal.id == owner_id
}
