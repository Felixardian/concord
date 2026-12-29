use std::collections::BTreeMap;
use std::path::Path;

use quote::ToTokens;
use syn::visit::{self, Visit};

use super::value::{Eval, Value, is_gated_type, leaf, source_text};
use crate::sources::{self, test_only};

const ROOTS: &[&str] = &["crates", "bins"];
const SKIPPED: &[&str] = &["crates/test-support/"];

#[derive(Clone, Debug, PartialEq)]
pub(super) struct Item {
    pub(super) path: String,
    pub(super) file: String,
    pub(super) line: usize,
    pub(super) values: Vec<Value>,
}

/// `crates/net/src/relay.rs` is `net::relay`; `bins/android/src/core.rs` is `android::core`.
pub(super) fn module_of(file: &str) -> String {
    let parts: Vec<&str> = file.split('/').collect();
    let mut module = vec![parts.get(1).copied().unwrap_or_default().to_string()];
    let rest = match parts.get(2) {
        Some(&"src") => &parts[3..],
        _ => &parts[2..],
    };
    for (index, part) in rest.iter().enumerate() {
        let part = part.strip_suffix(".rs").unwrap_or(part);
        let last = index + 1 == rest.len();
        if last && matches!(part, "lib" | "main" | "mod") {
            continue;
        }
        module.push(part.to_string());
    }
    module.join("::")
}

pub(super) fn scan(root: &Path) -> Result<Vec<Item>, String> {
    let mut items: BTreeMap<String, Item> = BTreeMap::new();
    for file in sources::live(root, ROOTS)? {
        if SKIPPED.iter().any(|skip| file.name.starts_with(skip)) {
            continue;
        }
        for item in items_of(&file.name, &file.syntax) {
            match items.get_mut(&item.path) {
                Some(seen) => seen.values.extend(item.values),
                None => {
                    items.insert(item.path.clone(), item);
                }
            }
        }
    }
    Ok(items.into_values().collect())
}

pub(super) fn scan_source(file: &str, source: &str) -> Result<Vec<Item>, String> {
    let parsed = syn::parse_file(source).map_err(|err| format!("{file}: {err}"))?;
    Ok(items_of(file, &parsed))
}

fn items_of(file: &str, parsed: &syn::File) -> Vec<Item> {
    let mut finder = Finder {
        owner: vec![module_of(file)],
        locals: BTreeMap::new(),
        items: Vec::new(),
        file,
    };
    finder.visit_file(parsed);
    finder.items
}

struct Finder<'a> {
    owner: Vec<String>,
    locals: BTreeMap<String, Value>,
    items: Vec<Item>,
    file: &'a str,
}

impl Finder<'_> {
    fn record(&mut self, ident: &syn::Ident, ty: &syn::Type, expr: &syn::Expr) {
        if !is_gated_type(ty) {
            return;
        }
        let value = match (Eval {
            locals: &self.locals,
        })
        .quantity(expr)
        {
            Some(quantity) => Value::Known(quantity),
            None => Value::Text(source_text(expr.to_token_stream())),
        };
        self.locals
            .entry(ident.to_string())
            .or_insert_with(|| value.clone());
        let mut path = self.owner.clone();
        path.push(ident.to_string());
        let path = path.join("::");
        match self.items.iter_mut().find(|item| item.path == path) {
            Some(item) => item.values.push(value),
            None => self.items.push(Item {
                path,
                file: self.file.to_string(),
                line: ident.span().start().line,
                values: vec![value],
            }),
        }
    }

    fn nested<F: FnOnce(&mut Self)>(&mut self, name: String, inner: F) {
        self.owner.push(name);
        inner(self);
        self.owner.pop();
    }
}

impl<'ast> Visit<'ast> for Finder<'_> {
    fn visit_item_mod(&mut self, item: &'ast syn::ItemMod) {
        if test_only(&item.attrs) {
            return;
        }
        self.nested(item.ident.to_string(), |this| {
            visit::visit_item_mod(this, item)
        });
    }

    fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
        if test_only(&item.attrs) {
            return;
        }
        self.nested(item.sig.ident.to_string(), |this| {
            visit::visit_item_fn(this, item)
        });
    }

    fn visit_impl_item_fn(&mut self, item: &'ast syn::ImplItemFn) {
        if test_only(&item.attrs) {
            return;
        }
        self.nested(item.sig.ident.to_string(), |this| {
            visit::visit_impl_item_fn(this, item);
        });
    }

    fn visit_item_impl(&mut self, item: &'ast syn::ItemImpl) {
        if test_only(&item.attrs) {
            return;
        }
        let owner = leaf(&item.self_ty).unwrap_or_else(|| "impl".to_string());
        self.nested(owner, |this| visit::visit_item_impl(this, item));
    }

    fn visit_item_trait(&mut self, item: &'ast syn::ItemTrait) {
        self.nested(item.ident.to_string(), |this| {
            visit::visit_item_trait(this, item)
        });
    }

    fn visit_item_const(&mut self, item: &'ast syn::ItemConst) {
        if test_only(&item.attrs) {
            return;
        }
        self.record(&item.ident, &item.ty, &item.expr);
        visit::visit_item_const(self, item);
    }

    fn visit_item_static(&mut self, item: &'ast syn::ItemStatic) {
        if test_only(&item.attrs) {
            return;
        }
        self.record(&item.ident, &item.ty, &item.expr);
        visit::visit_item_static(self, item);
    }

    fn visit_impl_item_const(&mut self, item: &'ast syn::ImplItemConst) {
        if test_only(&item.attrs) {
            return;
        }
        self.record(&item.ident, &item.ty, &item.expr);
        visit::visit_impl_item_const(self, item);
    }

    fn visit_trait_item_const(&mut self, item: &'ast syn::TraitItemConst) {
        if let Some((_, expr)) = &item.default {
            self.record(&item.ident, &item.ty, expr);
        }
        visit::visit_trait_item_const(self, item);
    }
}
