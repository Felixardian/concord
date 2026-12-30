/// Which rules' literals a URL holds, without the literals: their 64-bit hashes are a tenth of an
/// automaton's size and take no memory of their own to build. Two literals of one hash only make
/// a candidate more.
#[derive(Debug, Default)]
pub(super) struct Literals {
    starts: Vec<(u64, usize)>,
    start_lens: Vec<usize>,
    floating: Vec<Floating>,
    key_lens: Vec<usize>,
}

#[derive(Debug)]
struct Floating {
    key: u64,
    hash: u64,
    len: usize,
    rule: usize,
}

fn key(text: &[u8]) -> u64 {
    let mut key = [0; size_of::<u64>()];
    for (to, from) in key.iter_mut().zip(text) {
        *to = *from;
    }
    u64::from_be_bytes(key)
}

/// FNV-1a, which the hash of a prefix goes on from.
#[derive(Clone, Copy)]
struct Hash(u64);

impl Hash {
    const EMPTY: Hash = Hash(0xcbf2_9ce4_8422_2325);

    fn of(text: &[u8]) -> u64 {
        Hash::EMPTY.then(text).0
    }

    fn then(self, text: &[u8]) -> Hash {
        Hash(text.iter().fold(self.0, |hash, &byte| {
            (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
        }))
    }
}

fn equal<T>(sorted: &[T], key: u64, key_of: impl Fn(&T) -> u64) -> impl Iterator<Item = &T> {
    let from = sorted.partition_point(|item| key_of(item) < key);
    sorted
        .iter()
        .skip(from)
        .take_while(move |item| key_of(item) == key)
}

fn note(lens: &mut Vec<usize>, len: usize) {
    if let Err(at) = lens.binary_search(&len) {
        lens.insert(at, len);
    }
}

impl Literals {
    pub(super) fn add(&mut self, literal: &[u8], rule: usize, at_start: bool) {
        let hash = Hash::of(literal);
        if at_start {
            note(&mut self.start_lens, literal.len());
            self.starts.push((hash, rule));
        } else {
            note(&mut self.key_lens, literal.len().min(size_of::<u64>()));
            self.floating.push(Floating {
                key: key(literal),
                hash,
                len: literal.len(),
                rule,
            });
        }
    }

    /// Has to follow the last `add`.
    pub(super) fn finish(&mut self) {
        self.starts.sort_unstable();
        self.starts.shrink_to_fit();
        self.floating
            .sort_unstable_by_key(|literal| (literal.key, literal.rule));
        self.floating.shrink_to_fit();
    }

    pub(super) fn is_empty(&self) -> bool {
        self.starts.is_empty() && self.floating.is_empty()
    }

    pub(super) fn collect(&self, url: &[u8], out: &mut Vec<usize>) {
        let mut read = 0;
        let mut hash = Hash::EMPTY;
        for &len in &self.start_lens {
            let Some(more) = url.get(read..len) else {
                break;
            };
            hash = hash.then(more);
            read = len;
            out.extend(equal(&self.starts, hash.0, |&(hash, _)| hash).map(|&(_, rule)| rule));
        }
        for at in 0..url.len() {
            let rest = &url[at..];
            for &len in &self.key_lens {
                let Some(head) = rest.get(..len) else {
                    break;
                };
                out.extend(
                    equal(&self.floating, key(head), |literal| literal.key)
                        .filter(|literal| {
                            rest.get(..literal.len)
                                .is_some_and(|text| Hash::of(text) == literal.hash)
                        })
                        .map(|literal| literal.rule),
                );
            }
        }
    }
}

#[cfg(test)]
#[path = "literals_tests.rs"]
mod tests;
