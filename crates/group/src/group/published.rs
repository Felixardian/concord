use super::{Arc, FlowMeta, Group, Members, Node, Pick, Policy, Touch};

impl Group {
    pub(crate) fn refresh_provider(&self, provider: &crate::ProxyProvider) {
        if matches!(self.policy(), Policy::Select { .. })
            && self
                .parts
                .uses
                .iter()
                .any(|source| std::ptr::eq(source.as_ref(), provider))
        {
            self.members();
        }
    }

    pub(super) fn is_current(&self, members: &Members) -> bool {
        let versions = members.versions();
        self.parts.uses.len() == versions.len()
            && self
                .parts
                .uses
                .iter()
                .zip(versions)
                .all(|(provider, version)| provider.version() == *version)
    }

    pub(crate) fn current_members_id_if_fresh(&self) -> Option<u64> {
        let members = self.members.load();
        self.is_current(&members).then(|| members.id())
    }

    pub(crate) fn published_selection(self: &Arc<Self>, flow: &FlowMeta) -> Option<Node> {
        if !matches!(self.policy(), Policy::Select { .. }) {
            return None;
        }
        let members = self.members.load();
        if !self.is_current(&members) {
            return None;
        }
        match self.pick_with_members(&members, flow, None, Touch::No) {
            Pick::Node(node) => Some(node),
            Pick::Rejected { .. } => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::Rig;

    #[tokio::test]
    async fn stamp_does_not_rebuild_a_stale_snapshot() {
        let rig = Rig::new(
            "proxy-providers:
  p: {type: file, path: p.yaml}
proxy-groups:
  - {name: g, type: select, use: [p]}
",
        );
        let group = rig.out.group("g").unwrap();
        let old = group.members.load_full();
        rig.out
            .provider("p")
            .unwrap()
            .side_load(b"proxies: [{name: one, type: direct}]")
            .await
            .unwrap();
        group.members.store(old.clone());
        assert!(group.published_selection(&Rig::flow("a.test")).is_none());
        assert!(Arc::ptr_eq(&group.members.load_full(), &old));
    }
}
