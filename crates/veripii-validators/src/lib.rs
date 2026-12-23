#![forbid(unsafe_code)]

pub mod americas_uk;
pub mod apac;
pub mod contacts;
pub mod crypto;
pub mod custom_checksum;
pub mod device_pii;
pub mod eu_extended;
pub mod global_id;
pub mod national_id;
pub mod pci;
pub mod person_names;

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
        Arc::new(pci::SwiftBicValidator),
        Arc::new(pci::UsAbaValidator),
        Arc::new(national_id::MrzTd3Validator),
        Arc::new(national_id::MrzTd1Validator),
        Arc::new(eu_extended::EuEhicValidator),
        Arc::new(eu_extended::DeKvnrValidator),
        Arc::new(eu_extended::EsNussValidator),
        Arc::new(eu_extended::NlBtwValidator),
        Arc::new(eu_extended::ItPartitaIvaValidator),
        Arc::new(eu_extended::FrSirenValidator),
        Arc::new(eu_extended::UkDvlaValidator),
        Arc::new(eu_extended::UkUtrValidator),
        Arc::new(eu_extended::UkChiValidator),
        Arc::new(americas_uk::UsNpiValidator),
        Arc::new(americas_uk::UsMbiValidator),
        Arc::new(americas_uk::UsDeaValidator),
        Arc::new(americas_uk::BrCnsValidator),
        Arc::new(americas_uk::BrCnhValidator),
        Arc::new(americas_uk::BrPisValidator),
        Arc::new(americas_uk::BrCnpjValidator),
        Arc::new(americas_uk::BrTituloEleitorValidator),
        Arc::new(americas_uk::UkVatValidator),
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
        Arc::new(global_id::RuSnilsValidator),
        Arc::new(global_id::RuInnValidator),
        Arc::new(global_id::RuOmsValidator),
        Arc::new(global_id::UaRnokppValidator),
        Arc::new(global_id::KzIinValidator),
        Arc::new(global_id::CaSinValidator),
        Arc::new(global_id::BrCpfValidator),
        Arc::new(global_id::InAadhaarValidator),
        Arc::new(apac::AuTfnValidator),
        Arc::new(apac::AuMedicareValidator),
        Arc::new(apac::InPanValidator),
        Arc::new(apac::SgNricValidator),
        Arc::new(apac::JpMyNumberValidator),
        Arc::new(global_id::ChAhvValidator),
        Arc::new(global_id::UkNhsValidator),
        Arc::new(global_id::ImeiValidator),
        Arc::new(contacts::EmailValidator),
        Arc::new(contacts::PhoneE164Validator),
        Arc::new(device_pii::VinValidator),
        Arc::new(device_pii::BankingPinValidator),
        Arc::new(device_pii::ImsiValidator),
        Arc::new(device_pii::MacAddressValidator),
        Arc::new(device_pii::PublicIpv4Validator),
        Arc::new(device_pii::GpsCoordsValidator),
        Arc::new(device_pii::DobValidator),
        Arc::new(person_names::PersonFullNameValidator),
        Arc::new(custom_checksum::LuhnChecksumValidator),
        Arc::new(custom_checksum::Mod11ChecksumValidator),
        Arc::new(custom_checksum::Mod97ChecksumValidator),
        Arc::new(custom_checksum::VerhoeffChecksumValidator),
        Arc::new(crypto::Bip39MnemonicValidator),
        Arc::new(crypto::BtcWifValidator),
        Arc::new(crypto::Bip32XprvValidator),
        Arc::new(crypto::BtcAddressValidator),
        Arc::new(crypto::EthAddressValidator),
        Arc::new(crypto::OnePasswordSecretKeyValidator),
        Arc::new(crypto::BitLockerKeyValidator),
        Arc::new(crypto::AgeSecretKeyValidator),
        Arc::new(crypto::AppleFileVaultKeyValidator),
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
