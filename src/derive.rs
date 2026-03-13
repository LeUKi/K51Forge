use bs58;
use cid::Cid;
use multibase::Base;
use multihash::Multihash;

pub const LIBP2P_KEY_CODEC: u64 = 0x72;
pub const IDENTITY_MULTIHASH_CODE: u64 = 0x00;
const ED25519_PROTOBUF_PREFIX: [u8; 4] = [0x08, 0x01, 0x12, 0x20];

pub fn encode_ed25519_public_key(pubkey32: &[u8; 32]) -> [u8; 36] {
    let mut out = [0u8; 36];
    out[..4].copy_from_slice(&ED25519_PROTOBUF_PREFIX);
    out[4..].copy_from_slice(pubkey32);
    out
}

pub fn identity_multihash(payload: &[u8]) -> Result<Multihash<64>, String> {
    Multihash::<64>::wrap(IDENTITY_MULTIHASH_CODE, payload)
        .map_err(|e| format!("failed to wrap identity multihash: {e}"))
}

pub fn cid_for_public_key(pubkey32: &[u8; 32]) -> Result<Cid, String> {
    let protobuf = encode_ed25519_public_key(pubkey32);
    let mh = identity_multihash(&protobuf)?;
    Ok(Cid::new_v1(LIBP2P_KEY_CODEC, mh))
}

pub fn k51_for_public_key(pubkey32: &[u8; 32]) -> Result<String, String> {
    let cid = cid_for_public_key(pubkey32)?;
    cid.to_string_of_base(Base::Base36Lower)
        .map_err(|e| format!("failed to encode CID as base36lower: {e}"))
}

pub fn peer_id_for_public_key(pubkey32: &[u8; 32]) -> Result<String, String> {
    let protobuf = encode_ed25519_public_key(pubkey32);
    let mh = identity_multihash(&protobuf)?;
    Ok(bs58::encode(mh.to_bytes()).into_string())
}

#[cfg(test)]
mod tests {
    use cid::Cid;

    use super::{
        IDENTITY_MULTIHASH_CODE, LIBP2P_KEY_CODEC, encode_ed25519_public_key, identity_multihash,
        k51_for_public_key,
    };

    #[test]
    fn protobuf_prefix_and_length_are_correct() {
        let pubkey = [7u8; 32];
        let encoded = encode_ed25519_public_key(&pubkey);
        assert_eq!(&encoded[..4], &[0x08, 0x01, 0x12, 0x20]);
        assert_eq!(encoded.len(), 36);
        assert_eq!(&encoded[4..], &pubkey);
    }

    #[test]
    fn uses_identity_multihash_for_ed25519_public_key_proto() {
        let payload = [1u8; 36];
        let mh = identity_multihash(&payload).expect("identity multihash must wrap");
        assert_eq!(mh.code(), IDENTITY_MULTIHASH_CODE);
    }

    #[test]
    fn k51_round_trip_has_libp2p_key_codec() {
        let pubkey = [3u8; 32];
        let k51 = k51_for_public_key(&pubkey).expect("must derive k51");
        let cid = Cid::try_from(k51.as_str()).expect("must parse CID from k51");
        assert_eq!(cid.codec(), LIBP2P_KEY_CODEC);

        let rendered = cid
            .to_string_of_base(multibase::Base::Base36Lower)
            .expect("must render base36lower");
        assert_eq!(rendered, k51);
    }
}
