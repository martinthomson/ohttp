use crate::{
    Exporter, HpkeConfig, HpkeR, KeyData,
    crypto::Decrypt,
    hpke::{Aead, Kdf, Kem},
};

pub(super) fn vector_field(name: &str) -> Vec<u8> {
    let value = include_str!("testdata/xwing-hpke-draft05.hex")
        .lines()
        .filter_map(|line| line.split_once(' '))
        .find_map(|(field, value)| (field == name).then_some(value))
        .unwrap();
    hex::decode(value).unwrap()
}

#[test]
fn published_xwing_hpke_vector() {
    crate::init();
    let config = HpkeConfig::new(Kem::XWing, Kdf::HkdfSha256, Aead::ChaCha20Poly1305);
    #[cfg(feature = "nss")]
    if !config.supported() {
        // Hybrid key import can be available before the HPKE provider supports X-Wing.
        eprintln!("Skipping X-Wing vector: the NSS HPKE provider does not support X-Wing");
        return;
    }
    let public = vector_field("pkRm");
    let public_key = HpkeR::decode_public_key(Kem::XWing, &public).unwrap();
    #[cfg(feature = "rust-hpke")]
    let private_key = {
        let (key, derived_public) =
            crate::rh::hpke::derive_key_pair(Kem::XWing, &vector_field("ikmR")).unwrap();
        assert_eq!(derived_public.key_data().unwrap(), public);
        key
    };
    #[cfg(feature = "nss")]
    let private_key =
        crate::nss::hpke::import_xwing_test_key(vector_field("skRm").try_into().unwrap()).unwrap();

    let mut receiver = HpkeR::new(
        config,
        &public_key,
        &private_key,
        &vector_field("enc"),
        &vector_field("info"),
    )
    .unwrap();
    assert_eq!(
        receiver
            .open(&vector_field("aad"), &vector_field("ct"))
            .unwrap(),
        vector_field("pt")
    );

    let exported = vector_field("exported_value");
    let secret = receiver
        .export(&vector_field("exporter_context"), exported.len())
        .unwrap();
    assert_eq!(secret.key_data().unwrap(), exported);
}
