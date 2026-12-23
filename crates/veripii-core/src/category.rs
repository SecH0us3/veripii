use std::borrow::Cow;
use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::model::Verdict;

/// Открытый идентификатор категории данных (не закрытый enum — легко расширяется).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CategoryId(pub Cow<'static, str>);

impl CategoryId {
    pub const PCI: Self = Self(Cow::Borrowed("pci"));
    pub const NATIONAL_ID: Self = Self(Cow::Borrowed("national_id"));
    pub const CONTACT: Self = Self(Cow::Borrowed("contact"));
    pub const BINARY_DUMP: Self = Self(Cow::Borrowed("binary_dump"));
    pub const CRYPTO: Self = Self(Cow::Borrowed("crypto"));

    pub fn new(id: impl Into<Cow<'static, str>>) -> Self {
        Self(id.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for CategoryId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CategoryMeta {
    pub id: CategoryId,
    pub display_name: String,
    pub default_severity: Verdict,
}

/// Реестр категорий: автоматически питает прогресс-счётчики, репортеры и валидацию конфига.
pub trait CategoryRegistry: Send + Sync {
    fn register(&mut self, meta: CategoryMeta);
    fn get(&self, id: &CategoryId) -> Option<&CategoryMeta>;
    fn all(&self) -> Vec<&CategoryMeta>;
}

#[derive(Debug, Default)]
pub struct DefaultCategoryRegistry {
    order: Vec<CategoryId>,
    items: HashMap<CategoryId, CategoryMeta>,
}

impl DefaultCategoryRegistry {
    pub fn new() -> Self {
        Self::default()
    }
}

impl CategoryRegistry for DefaultCategoryRegistry {
    fn register(&mut self, meta: CategoryMeta) {
        if !self.items.contains_key(&meta.id) {
            self.order.push(meta.id.clone());
        }
        self.items.insert(meta.id.clone(), meta);
    }

    fn get(&self, id: &CategoryId) -> Option<&CategoryMeta> {
        self.items.get(id)
    }

    fn all(&self) -> Vec<&CategoryMeta> {
        self.order
            .iter()
            .filter_map(|id| self.items.get(id))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn category_registry_preserves_order_and_allows_custom_categories() {
        let mut reg = DefaultCategoryRegistry::new();
        reg.register(CategoryMeta {
            id: CategoryId::PCI,
            display_name: "PCI / Payment".to_string(),
            default_severity: Verdict::HardBlock,
        });
        reg.register(CategoryMeta {
            id: CategoryId::new("health_phi"),
            display_name: "Healthcare / PHI".to_string(),
            default_severity: Verdict::Warn,
        });

        let all = reg.all();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].id.as_str(), "pci");
        assert_eq!(all[1].id.as_str(), "health_phi");
        assert!(reg.get(&CategoryId::new("health_phi")).is_some());
    }
}
