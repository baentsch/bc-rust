//! Regression tests for the HMAC key-buffer overflow.
//!
//! RFC 2104 Section 2 requires that any key whose length is not greater than the
//! underlying hash's *block* length be used verbatim (only keys longer than the
//! block length are pre-hashed). For hashes whose block length exceeds the HMAC
//! output length (HMAC-SHA-384/512, block 128; all HMAC-SHA3 variants, blocks
//! 72..=144), a key in the range
//!
//! ```text
//! output_len  <  key_len  <=  block_len
//! ```
//!
//! used to overflow a fixed `[u8; LARGEST_HASHER_OUTPUT_LEN]` (= 64) buffer in
//! `HMAC::init` and panic in `copy_from_slice`. These are valid inputs (e.g. the
//! NIST/RFC "keylen = blocklen" KAT vectors), not misuse.
//!
//! Each test below constructs an HMAC with a key exactly the block length of the
//! underlying hash -- the largest verbatim (un-prehashed) key possible -- and
//! computes a MAC. Before the fix every case here panicked; afterwards each must
//! produce a MAC and round-trip through verification.

#[cfg(test)]
mod hmac_key_block_len_tests {
    use bouncycastle_core::key_material::{KeyMaterial, KeyType};
    use bouncycastle_core::traits::{Hash, MAC};
    use bouncycastle_hex as hex;
    use bouncycastle_hmac::*;
    use bouncycastle_sha2::{SHA224, SHA256, SHA384, SHA512};
    use bouncycastle_sha3::{SHA3_224, SHA3_256, SHA3_384, SHA3_512};

    // 200 bytes of headroom: larger than the largest supported block length (144).
    const KEY_CAP: usize = 200;

    /// Build a MAC key of `len` all-`0x0b` bytes, tagged `MACKey`.
    fn block_len_key(len: usize) -> KeyMaterial<KEY_CAP> {
        KeyMaterial::<KEY_CAP>::from_bytes_as_type(&vec![0x0bu8; len], KeyType::MACKey).unwrap()
    }

    /// For the given HMAC/HASH pair, a key of exactly `block_len` bytes (the
    /// largest key used verbatim per RFC 2104) must MAC without panicking and
    /// must round-trip through verification. `new_allow_weak_key` is used so the
    /// test is independent of the key's tagged security strength.
    fn assert_block_len_key_works<HASH>()
    where
        HASH: Hash + Default,
        HMAC<HASH>: MAC,
    {
        let block_len = HASH::default().block_bitlen() / 8;
        let key = block_len_key(block_len);

        let mac = HMAC::<HASH>::new_allow_weak_key(&key).expect("construction must not panic");
        let tag = mac.mac(b"Hi There");
        assert_eq!(tag.len(), HASH::default().output_len());

        let verifier = HMAC::<HASH>::new_allow_weak_key(&key).unwrap();
        assert!(verifier.verify(b"Hi There", &tag), "MAC must verify against itself");
    }

    #[test]
    fn block_len_key_sha224() {
        assert_block_len_key_works::<SHA224>(); // block 64
    }

    #[test]
    fn block_len_key_sha256() {
        assert_block_len_key_works::<SHA256>(); // block 64
    }

    #[test]
    fn block_len_key_sha384() {
        assert_block_len_key_works::<SHA384>(); // block 128
    }

    #[test]
    fn block_len_key_sha512() {
        assert_block_len_key_works::<SHA512>(); // block 128
    }

    #[test]
    fn block_len_key_sha3_224() {
        assert_block_len_key_works::<SHA3_224>(); // block 144 (largest)
    }

    #[test]
    fn block_len_key_sha3_256() {
        assert_block_len_key_works::<SHA3_256>(); // block 136
    }

    #[test]
    fn block_len_key_sha3_384() {
        assert_block_len_key_works::<SHA3_384>(); // block 104
    }

    #[test]
    fn block_len_key_sha3_512() {
        assert_block_len_key_works::<SHA3_512>(); // block 72
    }

    /// The originally reported reproducer: HMAC-SHA3-224 (block 144) with a
    /// 144-byte key. Kept as an explicit, self-contained regression case.
    #[test]
    fn reported_reproducer_sha3_224_144_byte_key() {
        let key = KeyMaterial::<KEY_CAP>::from_bytes_as_type(&[0u8; 144], KeyType::MACKey).unwrap();
        // Before the fix this panicked: key.len()=144 > 64-byte buffer.
        let _ = HMAC_SHA3_224::new_allow_weak_key(&key).expect("must not panic on a 144-byte key");
    }

    /// Known-answer tests for block-length keys, proving the fix produces
    /// *correct* MACs (not merely non-panicking ones). Reference values were
    /// computed independently with OpenSSL, e.g.:
    ///
    /// ```text
    /// printf 'Hi There' | openssl dgst -sha512 -mac HMAC \
    ///     -macopt hexkey:$(printf '0b%.0s' $(seq 1 128))
    /// ```
    #[test]
    fn block_len_key_known_answers() {
        // HMAC-SHA-512, 128-byte (= block length) key of all 0x0b.
        let key = block_len_key(128);
        let tag = HMAC::<SHA512>::new_allow_weak_key(&key).unwrap().mac(b"Hi There");
        assert_eq!(
            tag,
            hex::decode("e0853e8ef09d70a6ae8431a46c5c87590e12ad57f6ab11504a15bf500b431c112501952fe1fdcdc6464e3b16d26a070252abd243a0efafb5cd46fc11c6934658").unwrap()
        );

        // HMAC-SHA3-224, 144-byte (= largest supported block length) key of all 0x0b.
        let key = block_len_key(144);
        let tag = HMAC::<SHA3_224>::new_allow_weak_key(&key).unwrap().mac(b"Hi There");
        assert_eq!(
            tag,
            hex::decode("5b33b1ba7a853e8eb684015c77407b2a337d091348e48d386139b90e").unwrap()
        );
    }

    /// Sweep the whole previously-panicking range, output_len < key_len <= block_len,
    /// for the hash with the largest block (SHA3-224, block 144). Every length in
    /// this range must construct and MAC without panicking.
    #[test]
    fn full_key_range_sha3_224() {
        let output_len = SHA3_224::default().output_len();
        let block_len = SHA3_224::default().block_bitlen() / 8;
        for len in (output_len + 1)..=block_len {
            let key = block_len_key(len);
            let mac = HMAC::<SHA3_224>::new_allow_weak_key(&key)
                .unwrap_or_else(|_| panic!("construction failed for key_len={len}"));
            let _ = mac.mac(b"Hi There");
        }
    }
}
