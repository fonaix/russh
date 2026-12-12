//! openEuler's SSH-2.0 SM2KAP profile (not ECDH on the SM2 curve).
use elliptic_curve::sec1::ToSec1Point;
use elliptic_curve::{Generate, PrimeField};
use sm2::{PublicKey, Scalar, SecretKey};
use sm3::{Digest, Sm3};
use ssh_encoding::{Decode, Encode, Writer};
use zeroize::Zeroizing;

use crate::kex::{
    KexAlgorithm, KexAlgorithmImplementor, KexType, SharedSecret, compute_keys, encode_mpint,
};
use crate::session::Exchange;
use crate::{CryptoVec, Error, cipher, mac, msg};

pub(crate) struct Sm2KapType;
impl KexType for Sm2KapType {
    fn make(&self) -> KexAlgorithm {
        Sm2Kap {
            local_secret: None,
            shared: None,
        }
        .into()
    }
}

pub(crate) struct Sm2Kap {
    local_secret: Option<SecretKey>,
    shared: Option<Zeroizing<[u8; 32]>>,
}
impl std::fmt::Debug for Sm2Kap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sm2Kap").finish_non_exhaustive()
    }
}

// The distribution's KAP ID is binary, unlike the ASCII SM2 signing ID.
const KAP_ID: [u8; 16] = [1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8];
const CURVE_AB: [u8; 64] = hex_literal::hex!(
    "FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFC
     28E9FA9E9D9F5E344D5A9E4BCF6509A7F39789F515AB8F92DDBCBD414D940E93"
);
const GENERATOR: [u8; 64] = hex_literal::hex!(
    "32C4AE2C1F1981195F9904466A39C9948FE30BBFF2660BE1715A4589334C74C7
     BC3736A2F4F6779C59BDCEE36B692153D0A9877CC62A474002DF32E52139F0A0"
);

fn point(bytes: &[u8]) -> Result<PublicKey, Error> {
    if bytes.len() != 65 || bytes.first() != Some(&4) {
        return Err(Error::KexInit);
    }
    PublicKey::from_sec1_bytes(bytes).map_err(|_| Error::KexInit)
}

fn identity_hash(key: &PublicKey) -> Result<[u8; 32], Error> {
    let mut hash = Sm3::new();
    hash.update(128u16.to_be_bytes());
    hash.update(KAP_ID);
    hash.update(CURVE_AB);
    hash.update(GENERATOR);
    hash.update(
        key.to_sec1_point(false)
            .as_bytes()
            .get(1..)
            .ok_or(Error::KexInit)?,
    );
    Ok(hash.finalize().into())
}

fn x_bar(key: &PublicKey) -> Result<Scalar, Error> {
    let point = key.to_sec1_point(false);
    let mut bytes = sm2::FieldBytes::default();
    // w = 127: 2^127 + the low 127 bits of the affine x coordinate.
    bytes
        .get_mut(16..)
        .ok_or(Error::KexInit)?
        .copy_from_slice(point.as_bytes().get(17..33).ok_or(Error::KexInit)?);
    *bytes.get_mut(16).ok_or(Error::KexInit)? |= 0x80;
    Option::<Scalar>::from(Scalar::from_repr(bytes)).ok_or(Error::KexInit)
}

fn agree(secret: &SecretKey, remote: &[u8], server: bool) -> Result<Zeroizing<[u8; 32]>, Error> {
    let local = secret.public_key();
    let remote = point(remote)?;
    // This SSH profile passes each exchange key as both static and ephemeral.
    // t = d + x_bar(local)*d, U = t*(P_remote + x_bar(remote)*P_remote), h=1.
    let d = secret.to_nonzero_scalar();
    let t = Zeroizing::new(*d.as_ref() + x_bar(&local)? * d.as_ref());
    let peer = remote.to_projective();
    let shared = Zeroizing::new((peer + peer * x_bar(&remote)?) * *t);
    let shared_public = PublicKey::from_affine(shared.to_affine()).map_err(|_| Error::KexInit)?;
    let coordinates = Zeroizing::new(shared_public.to_sec1_point(false));
    let (client, server_key) = if server {
        (&remote, &local)
    } else {
        (&local, &remote)
    };
    // KDF for the fixed 32-byte result requires exactly counter block 1.
    let mut hash = Sm3::new();
    hash.update(coordinates.as_bytes().get(1..).ok_or(Error::KexInit)?);
    hash.update(identity_hash(client)?);
    hash.update(identity_hash(server_key)?);
    hash.update(1u32.to_be_bytes());
    let output: [u8; 32] = hash.finalize().into();
    if output == [0; 32] {
        return Err(Error::KexInit);
    }
    Ok(Zeroizing::new(output))
}

impl KexAlgorithmImplementor for Sm2Kap {
    fn skip_exchange(&self) -> bool {
        false
    }

    fn client_dh(
        &mut self,
        ephemeral: &mut Vec<u8>,
        writer: &mut impl Writer,
    ) -> Result<(), Error> {
        let secret = SecretKey::generate_from_rng(&mut rand::rng());
        *ephemeral = secret.public_key().to_sec1_point(false).as_bytes().to_vec();
        msg::KEX_ECDH_INIT.encode(writer)?;
        ephemeral.encode(writer)?;
        self.local_secret = Some(secret);
        Ok(())
    }

    fn server_dh(&mut self, exchange: &mut Exchange, payload: &[u8]) -> Result<(), Error> {
        let mut reader = ssh_encoding::Decoder::new(payload)?;
        if u8::decode(&mut reader)? != msg::KEX_ECDH_INIT {
            return Err(Error::KexInit);
        }
        let remote = Vec::<u8>::decode(&mut reader)?;
        if reader.remaining_len() != 0 {
            return Err(Error::KexInit);
        }
        let secret = SecretKey::generate_from_rng(&mut rand::rng());
        self.shared = Some(agree(&secret, &remote, true)?);
        exchange.server_ephemeral.clear();
        exchange
            .server_ephemeral
            .extend_from_slice(secret.public_key().to_sec1_point(false).as_bytes());
        Ok(())
    }

    fn compute_shared_secret(&mut self, remote: &[u8]) -> Result<(), Error> {
        let secret = self.local_secret.take().ok_or(Error::KexInit)?;
        self.shared = Some(agree(&secret, remote, false)?);
        Ok(())
    }

    fn shared_secret_bytes(&self) -> Option<&[u8]> {
        self.shared.as_ref().map(|s| s.as_slice())
    }

    fn compute_exchange_hash(
        &self,
        key: &[u8],
        exchange: &Exchange,
        buffer: &mut CryptoVec,
    ) -> Result<Vec<u8>, Error> {
        buffer.clear();
        exchange.client_id[..].encode(buffer)?;
        exchange.server_id[..].encode(buffer)?;
        exchange.client_kex_init[..].encode(buffer)?;
        exchange.server_kex_init[..].encode(buffer)?;
        buffer.extend(key);
        exchange.client_ephemeral[..].encode(buffer)?;
        exchange.server_ephemeral[..].encode(buffer)?;
        encode_mpint(
            self.shared.as_ref().ok_or(Error::KexInit)?.as_slice(),
            buffer,
        )?;
        Ok(Sm3::digest(&buffer).to_vec())
    }

    fn compute_keys(
        &self,
        session_id: &[u8],
        hash: &[u8],
        remote_cipher: cipher::Name,
        local_cipher: cipher::Name,
        remote_mac: mac::Name,
        local_mac: mac::Name,
        server: bool,
    ) -> Result<cipher::CipherPair, Error> {
        let secret =
            SharedSecret::from_mpint(self.shared.as_ref().ok_or(Error::KexInit)?.as_slice())?;
        compute_keys::<Sm3>(
            Some(&secret),
            session_id,
            hash,
            remote_cipher,
            local_cipher,
            remote_mac,
            local_mac,
            server,
        )
    }
}

#[cfg(test)]
mod tests {
    use crate::kex::KexAlgorithmImplementor;
    use crate::kex::sm2_kap::{Sm2Kap, agree, point};
    use elliptic_curve::sec1::ToSec1Point;
    use sm2::SecretKey;

    #[test]
    fn matches_openeuler_c_reference_and_binds_role_order() {
        let mut a = [0u8; 32];
        a[31] = 1;
        let mut b = a;
        b[31] = 2;
        let client = SecretKey::from_slice(&a).unwrap();
        let server = SecretKey::from_slice(&b).unwrap();
        let cp = client.public_key().to_sec1_point(false);
        let sp = server.public_key().to_sec1_point(false);
        // Independently generated by openEuler 9.3p2-11 kexsm2.c + OpenSSL 3.
        let expected =
            hex_literal::hex!("41a59fc645a0db17e18c212b4543c1991ba2b2fbb49f7e850c7d9726688c4c1c");
        assert_eq!(*agree(&client, sp.as_bytes(), false).unwrap(), expected);
        assert_eq!(*agree(&server, cp.as_bytes(), true).unwrap(), expected);
        assert_ne!(*agree(&client, sp.as_bytes(), true).unwrap(), expected);
    }

    #[test]
    fn rejects_invalid_points_and_missing_exchange_state() {
        for invalid in [vec![], vec![0], vec![4; 65], vec![2; 33], vec![4; 66]] {
            assert!(point(&invalid).is_err());
        }
        let mut exchange = Sm2Kap {
            local_secret: None,
            shared: None,
        };
        assert!(exchange.compute_shared_secret(&[4; 65]).is_err());
        assert!(exchange.shared_secret_bytes().is_none());
    }

    #[test]
    fn server_rejects_wrong_message_truncated_point_and_trailing_payload() {
        use crate::session::Exchange;
        use ssh_encoding::Encode;
        let key = SecretKey::from_slice(&[1; 32]).unwrap();
        let public = key.public_key().to_sec1_point(false);
        let mut valid = vec![crate::msg::KEX_ECDH_INIT];
        public.as_bytes().encode(&mut valid).unwrap();
        let mut trailing = valid.clone();
        trailing.push(0);
        let mut wrong_message = valid.clone();
        wrong_message[0] = crate::msg::KEX_ECDH_REPLY;
        valid.pop();
        for payload in [
            vec![],
            vec![30, 255, 255, 255, 255],
            valid,
            trailing,
            wrong_message,
        ] {
            let mut kex = Sm2Kap {
                local_secret: None,
                shared: None,
            };
            assert!(kex.server_dh(&mut Exchange::default(), &payload).is_err());
            assert!(kex.shared_secret_bytes().is_none());
        }
    }
}
