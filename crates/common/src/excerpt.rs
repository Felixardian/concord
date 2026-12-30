/// The rows of a list that have `search` in any case, up to `limit` of them. By default all.
#[derive(Clone, Debug, Default)]
pub struct Excerpt {
    search: Option<String>,
    limit: Option<usize>,
}

impl Excerpt {
    pub fn new(search: Option<&str>, limit: Option<usize>) -> Self {
        Excerpt {
            search: search.map(str::to_lowercase),
            limit,
        }
    }

    pub fn is_whole(&self) -> bool {
        self.search.is_none() && self.limit.is_none()
    }

    pub fn has(&self, text: &str) -> bool {
        let Some(search) = &self.search else {
            return true;
        };
        text.to_lowercase().contains(search)
    }

    pub fn take<T>(&self, mut rows: impl Iterator<Item = T>) -> (Vec<T>, Option<u32>) {
        let taken = rows.by_ref().take(self.limit.unwrap_or(usize::MAX));
        let taken = taken.collect();
        let more = u32::try_from(rows.count()).unwrap_or(u32::MAX);
        (taken, (more > 0).then_some(more))
    }
}
