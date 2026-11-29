use cbc::cipher::{InnerIvInit, Iv, IvSizeUser};
use cbc::{Decryptor, Encryptor};
use cipher::common::InnerUser;
use cipher::{
    Block, BlockCipherDecrypt, BlockCipherEncrypt, BlockModeDecrypt, BlockModeEncrypt, IvState,
};

use super::block::{BlockStreamCipher, PacketLengthProbe};

/// CBC wrapper that stores the decryption cipher and IV separately rather than
/// a `cbc::Decryptor`, because `Decryptor` is no longer `Clone` in cbc 0.2.
/// This allows stateless peeking at the packet length block without cloning.
pub struct CbcWrapper<C>
where
    C: BlockCipherEncrypt + BlockCipherDecrypt,
{
    encryptor: Encryptor<C>,
    /// Raw cipher used for decryption. `BlockCipherDecrypt::decrypt_block` takes
    /// `&self`, so this can be used without mutation for packet-length probing.
    dec_cipher: C,
    /// Current CBC decryption IV (i.e. the last ciphertext block consumed).
    dec_iv: Block<C>,
}

impl<C> CbcWrapper<C>
where
    C: BlockCipherEncrypt + BlockCipherDecrypt + Clone,
{
    #[must_use]
    fn decrypt_inner(&self, data: &mut [u8]) -> Iv<Self> {
        let mut dec = Decryptor::<&C>::inner_iv_init(&self.dec_cipher, &self.dec_iv);

        for chunk in data.chunks_exact_mut(C::block_size()) {
            #[allow(clippy::expect_used)]
            let block = <&mut Block<C>>::try_from(chunk).expect("chunk length matches block size");

            dec.decrypt_block(block);
        }

        dec.iv_state()
    }
}

impl<C: BlockCipherEncrypt + BlockCipherDecrypt> InnerUser for CbcWrapper<C> {
    type Inner = C;
}

impl<C: BlockCipherEncrypt + BlockCipherDecrypt> IvSizeUser for CbcWrapper<C> {
    type IvSize = C::BlockSize;
}

impl<C: BlockCipherEncrypt + BlockCipherDecrypt + Clone> BlockStreamCipher for CbcWrapper<C> {
    fn encrypt_data(&mut self, data: &mut [u8]) {
        for chunk in data.chunks_exact_mut(C::block_size()) {
            #[allow(clippy::expect_used)]
            let block = <&mut Block<C>>::try_from(chunk).expect("chunk length matches block size");
            self.encryptor.encrypt_block(block);
        }
    }

    fn decrypt_data(&mut self, data: &mut [u8]) {
        self.dec_iv = self.decrypt_inner(data)
    }
}

impl<C: BlockCipherEncrypt + BlockCipherDecrypt + Clone> PacketLengthProbe for CbcWrapper<C> {
    fn decrypt_packet_length_block(&self, first_block: &mut [u8; 16]) {
        let _ = self.decrypt_inner(first_block);
    }
}

impl<C: BlockCipherEncrypt + BlockCipherDecrypt + Clone> InnerIvInit for CbcWrapper<C> {
    #[inline]
    fn inner_iv_init(cipher: C, iv: &Iv<Self>) -> Self {
        Self {
            encryptor: Encryptor::inner_iv_init(cipher.clone(), iv),
            dec_cipher: cipher,
            dec_iv: iv.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use aes::Aes128;
    use cbc::cipher::KeyIvInit;
    #[cfg(feature = "cipher-3des")]
    use des::TdesEde3;

    use super::{BlockStreamCipher, CbcWrapper, PacketLengthProbe};

    #[test]
    fn packet_length_probe_does_not_advance_cbc_decryptor_state() {
        let plaintext = *b"0123456789ABCDEF";
        let key = fixture_bytes::<16>(11);
        let iv = fixture_bytes::<16>(5);

        let mut encryptor = CbcWrapper::<Aes128>::new(&key.into(), &iv.into());
        let mut ciphertext = plaintext;
        encryptor.encrypt_data(&mut ciphertext);

        let cipher = CbcWrapper::<Aes128>::new(&key.into(), &iv.into());
        let mut probed_block = ciphertext;
        cipher.decrypt_packet_length_block(&mut probed_block);
        assert_eq!(probed_block, plaintext);

        let mut decrypted = ciphertext;
        let mut cipher_after_probe = cipher;
        cipher_after_probe.decrypt_data(&mut decrypted);
        assert_eq!(decrypted, plaintext);
    }

    #[cfg(feature = "cipher-3des")]
    #[test]
    fn packet_length_probe_respects_3des_block_size() {
        let plaintext = *b"0123456789ABCDEF";
        let key = fixture_bytes::<24>(11);
        let iv = fixture_bytes::<8>(5);

        let mut encryptor = CbcWrapper::<TdesEde3>::new(&key.into(), &iv.into());
        let mut ciphertext = plaintext;
        encryptor.encrypt_data(&mut ciphertext);

        let cipher = CbcWrapper::<TdesEde3>::new(&key.into(), &iv.into());
        let mut probed_block = ciphertext;
        cipher.decrypt_packet_length_block(&mut probed_block);
        assert_eq!(probed_block, plaintext);
    }

    fn fixture_bytes<const N: usize>(seed: u8) -> [u8; N] {
        let mut bytes = [0; N];
        for (i, byte) in bytes.iter_mut().enumerate() {
            *byte = seed.wrapping_add(i as u8);
        }
        bytes
    }
}

#[cfg(test)]
mod sm4_cbc_tests {
    use crate::cipher::{
        CIPHERS, SM4_CBC,
        block::{BlockStreamCipher, PacketLengthProbe},
        cbc::CbcWrapper,
    };
    use crate::mac::{HMAC_SM3, MACS};
    use cbc::cipher::KeyIvInit;

    #[test]
    fn openssl_vector_chunking_length_peek_and_mac_rejection() {
        let key = hex_literal::hex!("0123456789abcdeffedcba9876543210");
        let iv = hex_literal::hex!("000102030405060708090a0b0c0d0e0f");
        let plain: Vec<u8> = (0..32).collect();
        // Independent OpenSSL enc -sm4-cbc -nopad vector.
        let expected = hex_literal::hex!("2677f46b09c122cc975533105bd4a22ad9ee98830e69745c9827f934a19621f8");
        let mut encrypted = plain.clone();
        let mut encryptor = CbcWrapper::<sm4::Sm4>::new((&key).into(), (&iv).into());
        for chunk in encrypted.chunks_mut(16) {
            encryptor.encrypt_data(chunk);
        }
        assert_eq!(encrypted, expected);
        let mut decryptor = CbcWrapper::<sm4::Sm4>::new((&key).into(), (&iv).into());
        let mut first: [u8; 16] = encrypted[..16].try_into().unwrap();
        decryptor.decrypt_packet_length_block(&mut first);
        assert_eq!(&first, &plain[..16]);
        for chunk in encrypted.chunks_mut(16) {
            decryptor.decrypt_data(chunk);
        }
        assert_eq!(encrypted, plain);
        let cipher = CIPHERS[&SM4_CBC];
        let mac = MACS[&HMAC_SM3];
        let mut sealing = cipher.make_sealing_key(&key, &iv, &[7; 32], mac);
        let mut opening = cipher.make_opening_key(&key, &iv, &[7; 32], mac);
        for sequence in 0..4 {
            let mut packet = vec![0u8; 32];
            packet[..4].copy_from_slice(&28u32.to_be_bytes());
            packet[4..].fill(sequence as u8);
            let mut tag = [0u8; 32];
            sealing.seal(sequence, &mut packet, &mut tag);
            assert_eq!(
                opening.decrypt_packet_length(sequence, &packet),
                28u32.to_be_bytes()
            );
            packet.extend_from_slice(&tag);
            if sequence == 3 {
                *packet.last_mut().unwrap() ^= 1;
                assert!(opening.open(sequence, &mut packet).is_err());
            } else {
                assert_eq!(
                    opening.open(sequence, &mut packet).unwrap(),
                    vec![sequence as u8; 28]
                );
            }
        }
    }
}
