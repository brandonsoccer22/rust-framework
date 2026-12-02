//! Shared fan-out for application broadcasts. Valkey delivers a publication to every
//! replica, including the one that accepted the HTTP request.

use std::borrow::Cow;
use std::io;
use std::time::Duration;

use redis::aio::{ConnectionManager, MultiplexedConnection};
use redis::{AsyncConnectionConfig, IntoConnectionInfo, ProtocolVersion, PushInfo, PushKind};
use serde::{Deserialize, Serialize};
use tokio::sync::{Semaphore, mpsc, watch};
use tokio::time::{sleep, timeout};

use super::app::App;
use super::{Publication, Shared};
use crate::config::reverb::Scaling;
use crate::crypt::hmac;

const BROKER_TIMEOUT: Duration = Duration::from_secs(3);
const SUBSCRIPTION_CAPACITY: usize = 256;
const MAX_PENDING_PUBLISHES: usize = 128;

pub(super) struct Subscription {
    _connection: MultiplexedConnection,
    events: mpsc::Receiver<Vec<u8>>,
    interrupted: watch::Receiver<()>,
}

pub(super) struct Broker {
    client: redis::Client,
    publisher: ConnectionManager,
    pending: Semaphore,
    channel: String,
    // Each subscriber connection owns a sender. Dropping it permanently
    // invalidates its sockets, even if a new subscription is already active.
    active: watch::Sender<Option<watch::Receiver<()>>>,
    max_payload: usize,
}

#[derive(Serialize, Deserialize)]
struct Envelope<'a> {
    #[serde(borrow)]
    app: Cow<'a, str>,
    signature: &'a str,
    #[serde(borrow)]
    payload: &'a serde_json::value::RawValue,
}

/// The publish cannot be acknowledged by the shared broker.
pub(super) struct Unavailable;

impl Envelope<'_> {
    fn parts<'a>(&'a self, channel: &'a str, lengths: &'a [[u8; 8]; 2]) -> [&'a [u8]; 6] {
        [
            b"reverb:rust:v1",
            &lengths[0],
            channel.as_bytes(),
            &lengths[1],
            self.app.as_bytes(),
            self.payload.get().as_bytes(),
        ]
    }

    fn lengths(&self, channel: &str) -> [[u8; 8]; 2] {
        [
            (channel.len() as u64).to_be_bytes(),
            (self.app.len() as u64).to_be_bytes(),
        ]
    }
}

impl Broker {
    pub(super) async fn connect(config: &Scaling, max_request: usize) -> io::Result<(Self, Subscription)> {
        if config.channel.is_empty() || config.channel.len() > 255 {
            return Err(io::Error::other("invalid Reverb scaling channel"));
        }
        let info = config
            .url
            .as_str()
            .into_connection_info()
            .map_err(|_| io::Error::other("invalid REVERB_SCALING_URL"))?;
        let protocol = info.redis_settings().clone().set_protocol(ProtocolVersion::RESP3);
        let client = redis::Client::open(info.set_redis_settings(protocol))
            .map_err(|_| io::Error::other("invalid REVERB_SCALING_URL"))?;
        let publisher = timeout(BROKER_TIMEOUT, ConnectionManager::new(client.clone()))
            .await
            .ok()
            .and_then(Result::ok)
            .ok_or_else(|| io::Error::other("could not connect the Reverb scaling publisher"))?;
        let broker = Self {
            client,
            publisher,
            pending: Semaphore::new(MAX_PENDING_PUBLISHES),
            channel: config.channel.clone(),
            active: watch::Sender::new(None),
            // The canonical event array repeats field names and channel metadata.
            max_payload: max_request.saturating_mul(2).saturating_add(4096),
        };
        let subscriber = broker.subscribe().await?;

        Ok((broker, subscriber))
    }

    async fn subscribe(&self) -> io::Result<Subscription> {
        let (events, receiver) = mpsc::channel(SUBSCRIPTION_CAPACITY);
        let (signal, interrupted) = watch::channel(());
        let maximum = self.max_payload;
        let options =
            AsyncConnectionConfig::new().set_push_sender(move |push: PushInfo| -> Result<(), redis::aio::SendError> {
                if push.kind == PushKind::Disconnection {
                    signal.send_replace(());
                } else if push.kind == PushKind::Message {
                    let Some(redis::Value::BulkString(bytes)) = push.data.into_iter().nth(1) else {
                        return Ok(());
                    };
                    if bytes.len() <= maximum && events.try_send(bytes).is_err() {
                        // Pub/sub cannot replay an overflowed item. Force this node's
                        // clients to reconnect and let the application recover state.
                        signal.send_replace(());
                    }
                }
                Ok(())
            });
        timeout(BROKER_TIMEOUT, async {
            let mut connection = self
                .client
                .get_multiplexed_async_connection_with_config(&options)
                .await?;
            connection.subscribe(&self.channel).await?;
            Ok::<_, redis::RedisError>(Subscription {
                _connection: connection,
                events: receiver,
                interrupted,
            })
        })
        .await
        .ok()
        .and_then(Result::ok)
        .ok_or_else(|| io::Error::other("could not subscribe the Reverb scaling replica"))
    }

    pub(super) fn subscription(&self) -> Option<watch::Receiver<()>> {
        self.active.borrow().clone()
    }

    pub(super) async fn publish(&self, app: &App, events: &[Publication<'_>]) -> Result<(), Unavailable> {
        if self.subscription().is_none() {
            return Err(Unavailable);
        }
        let _slot = self.pending.try_acquire().map_err(|_| Unavailable)?;
        let payload = serde_json::value::to_raw_value(events).map_err(|_| Unavailable)?;
        let mut envelope = Envelope {
            app: app.settings.id.as_str().into(),
            signature: "",
            payload: &payload,
        };
        let signature = hmac::sign(
            app.settings.secret.as_bytes(),
            envelope.parts(&self.channel, &envelope.lengths(&self.channel)),
        );
        envelope.signature = &signature;
        let envelope = serde_json::to_vec(&envelope).map_err(|_| Unavailable)?;
        if envelope.len() > self.max_payload {
            return Err(Unavailable);
        }
        let mut connection = self.publisher.clone();
        match timeout(
            BROKER_TIMEOUT,
            redis::cmd("PUBLISH")
                .arg(&self.channel)
                .arg(envelope)
                .query_async::<usize>(&mut connection),
        )
        .await
        {
            Ok(Ok(count)) if count > 0 => Ok(()),
            _ => Err(Unavailable),
        }
    }

    fn deliver(&self, shared: &Shared, bytes: &[u8]) {
        if bytes.len() > self.max_payload {
            return;
        }
        let Ok(envelope) = serde_json::from_slice::<Envelope<'_>>(bytes) else {
            return;
        };
        let Some(app) = shared.app_by_id(&envelope.app) else {
            return;
        };
        if !hmac::verify(
            app.settings.secret.as_bytes(),
            envelope.parts(&self.channel, &envelope.lengths(&self.channel)),
            envelope.signature,
        ) {
            return;
        }
        if let Ok(events) = serde_json::from_str::<Vec<Publication<'_>>>(envelope.payload.get()) {
            for event in events {
                event.deliver(&app);
            }
        }
    }

    pub(super) async fn listen(&self, shared: &Shared, mut subscriber: Subscription) {
        loop {
            let (generation, active) = watch::channel(());
            self.active.send_replace(Some(active));
            loop {
                tokio::select! {
                    biased;
                    _ = subscriber.interrupted.changed() => break,
                    message = subscriber.events.recv() => match message {
                        Some(bytes) => self.deliver(shared, &bytes),
                        None => break,
                    },
                }
            }
            self.active.send_replace(None);
            drop(generation);
            drop(subscriber);
            tracing::warn!("Reverb scaling subscription disconnected");
            let mut delay = Duration::from_millis(100);
            loop {
                sleep(delay).await;
                if let Ok(connection) = self.subscribe().await {
                    subscriber = connection;
                    break;
                }
                delay = (delay * 2).min(Duration::from_secs(5));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_envelope_preserves_escaped_ids_and_separates_topics() {
        let payload = serde_json::value::to_raw_value(&["published"]).unwrap();
        let mut envelope = Envelope {
            app: "app\"id".into(),
            signature: "",
            payload: &payload,
        };
        let channel = "deploy\nreverb";
        let signature = hmac::sign(b"secret", envelope.parts(channel, &envelope.lengths(channel)));
        envelope.signature = &signature;

        let json = serde_json::to_vec(&envelope).unwrap();
        let decoded: Envelope<'_> = serde_json::from_slice(&json).unwrap();
        assert_eq!(decoded.app, "app\"id");
        assert!(hmac::verify(
            b"secret",
            decoded.parts(channel, &decoded.lengths(channel)),
            decoded.signature
        ));

        let other = "deploy";
        let shifted = Envelope {
            app: "reverb\napp\"id".into(),
            ..decoded
        };
        assert!(!hmac::verify(
            b"secret",
            shifted.parts(other, &shifted.lengths(other)),
            shifted.signature
        ));
    }
}
