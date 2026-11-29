//! Pure Rust GM client/server interoperability and explicit client rekey.
use std::borrow::Cow;
use std::sync::Arc;
use std::time::Duration;

use russh::keys::{Algorithm, PrivateKey, PublicKeyOrCertificate};
use russh::{Channel, ChannelMsg, Disconnect, Preferred, cipher, client, kex, mac, server};
use ssh_key::private::{KeypairData, Sm2Keypair};

struct Peer;
impl client::Handler for Peer {
    type Error = russh::Error;
    async fn check_server_key(
        &mut self,
        key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(
            matches!(key, PublicKeyOrCertificate::PublicKey { key, .. } if key.algorithm() == Algorithm::Sm2),
        )
    }
}
impl server::Handler for Peer {
    type Error = russh::Error;
    async fn auth_none(&mut self, _: &str) -> Result<server::Auth, Self::Error> {
        Ok(server::Auth::Accept)
    }
    async fn channel_open_session(
        &mut self,
        mut channel: Channel<server::Msg>,
        reply: server::ChannelOpenHandle,
        _: &mut server::Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        tokio::spawn(async move {
            while let Some(message) = channel.wait().await {
                if let ChannelMsg::Data { data } = message {
                    channel.data(&data[..]).await.unwrap();
                }
            }
        });
        Ok(())
    }
}

fn preferred() -> Preferred {
    Preferred {
        kex: Cow::Owned(vec![kex::SM2_SM3]),
        key: Cow::Owned(vec![Algorithm::Sm2]),
        cipher: Cow::Owned(vec![cipher::SM4_CTR]),
        mac: Cow::Owned(vec![mac::HMAC_SM3]),
        ..Preferred::default()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gm_shared_channels_survive_repeated_client_rekey() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let key = PrivateKey::new(
            KeypairData::Sm2(Sm2Keypair::from_bytes(&[1; 32]).unwrap()),
            "test",
        )
        .unwrap();
        let config = Arc::new(server::Config {
            preferred: preferred(),
            keys: vec![key],
            ..Default::default()
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            server::run_stream(config, socket, Peer)
                .await
                .unwrap()
                .await
                .unwrap();
        });
        let config = Arc::new(client::Config {
            preferred: preferred(),
            ..Default::default()
        });
        let mut client = client::connect(config, address, Peer).await.unwrap();
        assert!(client.authenticate_none("fixture").await.unwrap().success());
        let mut first = client.channel_open_session().await.unwrap();
        let mut second = client.channel_open_session().await.unwrap();
        for round in 0..4u8 {
            if round > 0 {
                client.rekey_soon().await.unwrap();
            }
            for channel in [&mut first, &mut second] {
                let payload = vec![round; 8192];
                channel.data(payload.as_slice()).await.unwrap();
                let mut echoed = Vec::new();
                while echoed.len() < payload.len() {
                    match channel.wait().await.unwrap() {
                        ChannelMsg::Data { data } => echoed.extend_from_slice(&data),
                        other => panic!("unexpected echo message: {other:?}"),
                    }
                }
                assert_eq!(echoed, payload);
            }
        }
        client
            .disconnect(Disconnect::ByApplication, "done", "")
            .await
            .unwrap();
        server.await.unwrap();
    })
    .await
    .expect("GM rekey and channel traffic must finish");
}
