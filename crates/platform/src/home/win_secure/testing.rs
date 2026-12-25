use std::io;

use super::super::win_policy::parse_owner_sid;
use super::acl::query_process_identity;
use super::{Guard, OwnerSidConfig, permission_denied};

impl Guard {
    pub(in crate::home) fn for_testing(owner_sid: Option<&str>) -> io::Result<Self> {
        let id = query_process_identity()?;
        let owner_sid = match owner_sid {
            Some(raw) => match parse_owner_sid(raw) {
                Some(parsed) => OwnerSidConfig::Valid(parsed),
                None => return Err(permission_denied("invalid Windows owner SID")),
            },
            None => OwnerSidConfig::Unset,
        };
        Ok(Self::new(id.user_sid, id.default_owner_sid, owner_sid))
    }

    pub(in crate::home) fn current_process_sid() -> io::Result<String> {
        Ok(query_process_identity()?.user_sid)
    }
}
