#![warn(missing_docs)]
#![allow(unused)]

//! Smart Card PIN serialization and deserialization testing
//!
//! This test module validates the proper serialization and deserialization
//! of smart card PIN data structures using bincode. It ensures that PIN
//! data can be safely stored and retrieved while maintaining consistency
//! across serialization boundaries.

#[path = "../src/hsm2.rs"]
mod hsm2;

#[path = "../src/applets/mod.rs"]
mod applets;

#[path = "../src/ca/ca_common.rs"]
mod ca;

#[path = "../src/main_config.rs"]
mod main_config;

#[path = "../src/utility.rs"]
mod utility;

#[path = "../src/tpm2.rs"]
mod tpm2;

use ca::SmartCardPin2;
pub use main_config::MainConfiguration;
use serde::{Deserialize, Serialize};

/// Test smart card PIN serialization and deserialization consistency
///
/// This test validates that a SmartCardPin2 object can be:
/// 1. Converted from a string PIN ("123456")
/// 2. Serialized using bincode
/// 3. Deserialized back to the original structure
/// 4. Maintain string representation consistency after round-trip
///
/// This ensures PIN data integrity during storage and retrieval operations.
#[test]
fn test_smardcard_answers() {
    // Create a default SmartCardPin2 and set it to "123456"
    let mut scpin = SmartCardPin2::default();
    scpin = "123456".into();

    // Serialize the PIN using bincode
    let contents = bincode::serialize(&scpin).unwrap();

    // Deserialize back to SmartCardPin2
    let scpin2: SmartCardPin2 = bincode::deserialize(&contents).unwrap();

    // Verify that the string representation remains consistent after serialization round-trip
    assert_eq!(scpin.to_string(), scpin2.to_string());
}

/// Test that the hardware security module pins do not appear in debug output
///
/// The configuration is dumped with `{:#?}` in a few places, so the pin types have to
/// redact themselves rather than print their contents.
#[test]
fn hsm_pins_are_redacted_in_debug() {
    let config = main_config::SecurityModuleConfiguration::Hardware {
        hsm_path_override: None,
        hsm_pin: main_config::SecretString::new("the admin pin".into()),
        hsm_pin2: main_config::SecretString::new("the user pin".into()),
        hsm_slot: Some(3),
    };

    let debug = format!("{config:#?}");
    assert!(!debug.contains("the admin pin"), "pin leaked into {debug}");
    assert!(!debug.contains("the user pin"), "pin leaked into {debug}");
    // The rest of the variant still has to be inspectable.
    assert!(debug.contains("Hardware"));
    assert!(debug.contains("3"));
}

/// Test that the pins survive a configuration round trip
///
/// The secret type must still be stored as an ordinary string, both so that existing
/// configuration files keep loading and so that a service can be reconfigured by hand.
#[test]
fn hsm_pins_round_trip_through_toml() {
    let config = main_config::SecurityModuleConfiguration::Hardware {
        hsm_path_override: None,
        hsm_pin: main_config::SecretString::new("12345678".into()),
        hsm_pin2: main_config::SecretString::new("87654321".into()),
        hsm_slot: None,
    };

    let value = toml::Value::try_from(&config).unwrap();
    // Stored as a plain string, so old and hand written files are unaffected.
    let text = value.to_string();
    assert!(text.contains("12345678"), "{text}");

    let parsed: main_config::SecurityModuleConfiguration = value.try_into().unwrap();

    match parsed {
        main_config::SecurityModuleConfiguration::Hardware {
            hsm_pin,
            hsm_pin2,
            hsm_slot,
            hsm_path_override,
        } => {
            assert_eq!(hsm_pin.as_str(), "12345678");
            assert_eq!(hsm_pin2.as_str(), "87654321");
            assert_eq!(hsm_slot, None);
            assert_eq!(hsm_path_override, None);
        }
        _ => panic!("Wrong variant parsed back"),
    }
}

/// Test that the copy handed to the hsm api carries the same pin
#[test]
fn hsm_pin_zeroized_clone_matches() {
    let pin = main_config::SecretString::new("12345678".into());

    let copy = pin.zeroized_clone();
    assert_eq!(&*copy, "12345678");
    assert_eq!(pin.as_str(), copy.as_str());
}
