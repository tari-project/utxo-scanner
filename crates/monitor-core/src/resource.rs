// Copyright 2026 The Tari Project
// SPDX-License-Identifier: BSD-3-Clause

//! Add-resource validation (DESIGN §7, Q7): a resource is monitorable only if it is a stealth
//! resource, embeds a valid non-identity view key, and its view key matches a valid stored view
//! secret we hold.

use tari_crypto::{
    keys::PublicKey,
    ristretto::{RistrettoPublicKey, RistrettoSecretKey},
    tari_utilities::ByteArray,
};
use tari_ootle_common_types::engine_types::resource::Resource;
use tari_template_lib_types::ResourceType;

use crate::types::ViewKeyRow;

#[derive(Debug, thiserror::Error)]
pub enum ResourceValidationError {
    #[error("not a stealth resource (resource type is {resource_type:?}); only stealth resources have UTXOs")]
    NotStealth { resource_type: ResourceType },
    #[error("resource is not viewable (it embeds no view key)")]
    NotViewable,
    #[error("resource embeds a malformed or identity view key")]
    InvalidResourceViewKey,
    #[error("you don't hold the view key for this resource")]
    NoMatchingViewKey,
    #[error("stored view key #{id} is corrupt (secret does not match public key)")]
    CorruptStoredViewKey { id: i64 },
}

/// Validates a resource for monitoring and returns the stored view key whose secret derives (and
/// whose stored public column matches) the resource's embedded view key.
pub fn find_matching_view_key<'a>(
    resource: &Resource,
    view_keys: &'a [ViewKeyRow],
) -> Result<&'a ViewKeyRow, ResourceValidationError> {
    let resource_type = resource.resource_type();
    if !resource_type.is_stealth() {
        return Err(ResourceValidationError::NotStealth { resource_type });
    }
    let view_key = resource.view_key().ok_or(ResourceValidationError::NotViewable)?;
    let expected_public = resource
        .to_view_key_public_key()
        .map_err(|_| ResourceValidationError::InvalidResourceViewKey)?
        .ok_or(ResourceValidationError::NotViewable)?;
    if expected_public == RistrettoPublicKey::default() {
        return Err(ResourceValidationError::InvalidResourceViewKey);
    }

    let mut corrupt_id = None;
    for key in view_keys {
        let Ok(secret) = RistrettoSecretKey::from_canonical_bytes(&key.secret) else {
            if key.public == *view_key {
                corrupt_id.get_or_insert(key.id);
            }
            continue;
        };
        if secret == RistrettoSecretKey::default() {
            if key.public == *view_key {
                corrupt_id.get_or_insert(key.id);
            }
            continue;
        }
        let derived_public = RistrettoPublicKey::from_secret_key(&secret);
        if key.public == *view_key && derived_public == expected_public {
            return Ok(key);
        }
        if key.public == *view_key || derived_public == expected_public {
            corrupt_id.get_or_insert(key.id);
        }
    }

    if let Some(id) = corrupt_id {
        return Err(ResourceValidationError::CorruptStoredViewKey { id });
    }
    Err(ResourceValidationError::NoMatchingViewKey)
}

#[cfg(test)]
mod tests {
    use chrono::Utc;
    use tari_template_lib_types::{
        Metadata,
        SubstateOwnerRule,
        access_rules::ResourceAccessRules,
        crypto::RistrettoPublicKeyBytes,
    };

    use super::*;
    use crate::keys::ViewKeyPair;

    fn resource(resource_type: ResourceType, view_key: Option<RistrettoPublicKeyBytes>) -> Resource {
        Resource::new(
            resource_type,
            SubstateOwnerRule::None,
            ResourceAccessRules::default(),
            Metadata::default(),
            view_key,
            None,
            6,
            false,
        )
    }

    fn key_row(n: u8) -> ViewKeyRow {
        let pair = ViewKeyPair::from_secret(RistrettoSecretKey::from(n as u64));
        ViewKeyRow {
            id: n as i64,
            label: format!("key-{n}"),
            secret: pair.secret_bytes(),
            public: pair.public,
            created_at: Utc::now(),
        }
    }

    #[test]
    fn rejects_non_stealth_resources() {
        let resource = resource(ResourceType::Fungible, Some(key_row(1).public));
        let err = find_matching_view_key(&resource, &[key_row(1)]).unwrap_err();
        assert!(matches!(err, ResourceValidationError::NotStealth { .. }));
    }

    #[test]
    fn rejects_resources_without_a_view_key() {
        let resource = resource(ResourceType::Stealth, None);
        let err = find_matching_view_key(&resource, &[key_row(1)]).unwrap_err();
        assert!(matches!(err, ResourceValidationError::NotViewable));
    }

    #[test]
    fn rejects_when_no_stored_key_matches() {
        let resource = resource(ResourceType::Stealth, Some(key_row(9).public));
        let err = find_matching_view_key(&resource, &[key_row(1), key_row(2)]).unwrap_err();
        assert!(matches!(err, ResourceValidationError::NoMatchingViewKey));
    }

    #[test]
    fn returns_the_matching_key() {
        let resource = resource(ResourceType::Stealth, Some(key_row(2).public));
        let keys = [key_row(1), key_row(2)];
        let key = find_matching_view_key(&resource, &keys).unwrap();
        assert_eq!(key.id, 2);
    }

    #[test]
    fn rejects_identity_and_non_canonical_resource_view_keys() {
        // Identity Ristretto point `[0u8; 32]` is not a valid viewable balance key even if a zero row exists.
        let zero_row = ViewKeyRow {
            id: 10,
            label: "zero".to_string(),
            secret: [0u8; 32],
            public: RistrettoPublicKeyBytes::zero(),
            created_at: Utc::now(),
        };
        let identity_resource = resource(ResourceType::Stealth, Some(RistrettoPublicKeyBytes::zero()));
        let err = find_matching_view_key(&identity_resource, &[zero_row]).unwrap_err();
        assert!(matches!(err, ResourceValidationError::InvalidResourceViewKey));

        // Non-canonical compressed Ristretto point bytes `[0xFF; 32]` must also be rejected.
        let non_canonical_pk = RistrettoPublicKeyBytes::from_bytes(&[0xFF; 32]).unwrap();
        let bad_row = ViewKeyRow {
            id: 11,
            label: "bad-pk".to_string(),
            secret: key_row(1).secret,
            public: non_canonical_pk,
            created_at: Utc::now(),
        };
        let bad_resource = resource(ResourceType::Stealth, Some(non_canonical_pk));
        let err = find_matching_view_key(&bad_resource, &[bad_row]).unwrap_err();
        assert!(matches!(err, ResourceValidationError::InvalidResourceViewKey));
    }

    #[test]
    fn rejects_stored_key_with_non_canonical_zero_or_mismatched_secret() {
        let valid = key_row(2);
        let other = key_row(3);
        let target = resource(ResourceType::Stealth, Some(valid.public));

        // Non-canonical scalar bytes paired with matching public key.
        let mut bad_scalar = valid.clone();
        bad_scalar.id = 21;
        bad_scalar.secret = [0xFF; 32];
        let err = find_matching_view_key(&target, std::slice::from_ref(&bad_scalar)).unwrap_err();
        assert!(matches!(err, ResourceValidationError::CorruptStoredViewKey { id: 21 }));

        // Zero scalar paired with non-zero public key.
        let mut zero_scalar = valid.clone();
        zero_scalar.id = 22;
        zero_scalar.secret = [0u8; 32];
        let err = find_matching_view_key(&target, &[zero_scalar]).unwrap_err();
        assert!(matches!(err, ResourceValidationError::CorruptStoredViewKey { id: 22 }));

        // Valid scalar whose derived public key does not match `public`.
        let mut mismatched_secret = valid.clone();
        mismatched_secret.id = 23;
        mismatched_secret.secret = other.secret;
        let err = find_matching_view_key(&target, &[mismatched_secret]).unwrap_err();
        assert!(matches!(err, ResourceValidationError::CorruptStoredViewKey { id: 23 }));

        // Valid matching secret paired with a corrupted `public` column is also surfaced as corrupt.
        let mut mismatched_public = valid.clone();
        mismatched_public.id = 24;
        mismatched_public.public = other.public;
        let err = find_matching_view_key(&target, &[mismatched_public]).unwrap_err();
        assert!(matches!(err, ResourceValidationError::CorruptStoredViewKey { id: 24 }));

        // If an earlier entry is corrupt and a later entry holds the valid pair, the valid entry wins.
        let mut valid_later = valid;
        valid_later.id = 25;
        let candidates = [bad_scalar, valid_later];
        let matched = find_matching_view_key(&target, &candidates).unwrap();
        assert_eq!(matched.id, 25);
    }
}
