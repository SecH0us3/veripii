#![forbid(unsafe_code)]

pub mod contacts;
pub mod national_id;
pub mod pci;

use std::collections::HashMap;
use std::sync::Arc;

use veripii_core::Validator;

pub fn default_validators() -> HashMap<String, Arc<dyn Validator>> {
    let list: Vec<Arc<dyn Validator>> = vec![
        Arc::new(pci::LuhnPanValidator),
        Arc::new(pci::PciTrack1Validator),
        Arc::new(pci::PciTrack2Validator),
        Arc::new(pci::CvvContextValidator),
        Arc::new(pci::IbanMod97Validator),
        Arc::new(pci::UsAbaValidator),
        Arc::new(national_id::MrzTd3Validator),
        Arc::new(national_id::UsSsnValidator),
        Arc::new(national_id::UsItinValidator),
        Arc::new(national_id::DeSteuerIdValidator),
        Arc::new(national_id::DeRvnrValidator),
        Arc::new(national_id::FrNirValidator),
        Arc::new(national_id::UkNinoValidator),
        Arc::new(national_id::EsDniNieValidator),
        Arc::new(national_id::ItCodiceFiscaleValidator),
        Arc::new(national_id::PlPeselValidator),
        Arc::new(national_id::NlBsnValidator),
        Arc::new(national_id::SePersonnummerValidator),
        Arc::new(contacts::EmailValidator),
        Arc::new(contacts::PhoneE164Validator),
    ];

    list.into_iter().map(|v| (v.id().to_string(), v)).collect()
}

/// Удаляет пробелы, дефисы и zero-width Unicode символы.
pub(crate) fn normalize_alnum(input: &str) -> String {
    input
        .chars()
        .filter(|&c| {
            !matches!(
                c,
                ' ' | '-' | '\t' | '\u{200B}' | '\u{200C}' | '\u{200D}' | '\u{FEFF}'
            )
        })
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

pub(crate) fn digits_only(input: &str) -> String {
    input.chars().filter(|c| c.is_ascii_digit()).collect()
}

pub(crate) fn luhn_check(digits: &str) -> bool {
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let mut sum: u32 = 0;
    let mut double = false;
    for b in digits.bytes().rev() {
        let mut d = (b - b'0') as u32;
        if double {
            d *= 2;
            if d > 9 {
                d -= 9;
            }
        }
        sum += d;
        double = !double;
    }
    sum.is_multiple_of(10)
}

pub(crate) fn all_same_char(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    chars.all(|c| c == first)
}
