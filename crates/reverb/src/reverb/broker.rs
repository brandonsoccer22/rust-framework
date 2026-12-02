//! Shared fan-out for application broadcasts. Valkey delivers a publication to every
//! replica, including the one that accepted the HTTP request.

use std::io;
use std::sync::{PoisonError, RwLock};
use std::time::Duration;

use redis::aio::{ConnectionManager, MultiplexedConnection};
use redis::{AsyncConnectionConfig, IntoConnectionInfo, ProtocolVersion, PushInfo, PushKind};
use serde::{Deserialize, Serialize};
use tokio::sync::{Semaphore, mpsc, watch};
use tokio::time::{sleep, timeout};

use super::Shared;
use super::api::{Publication, Refusal};
use super::app::App;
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
    active: RwLock<Option<watch::Receiver<()>>>,
    max_payload: usize,
}

#[derive(Serialize, Deserialize)]
struct Envelope<'a> {
    app: &'a str,
    signature: &'a str,
    #[serde(borrow)]
    payload: &'a serde_json::value::RawValue,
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
            active: RwLock::new(None),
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
        self.active.read().unwrap_or_else(PoisonError::into_inner).clone()
    }

    pub(super) async fn publish(&self, app: &App, events: &[Publication<'_>]) -> Result<(), Refusal> {
        if self.subscription().is_none() {
            return Err(Refusal::Unavailable);
        }
        let _slot = self.pending.try_acquire().map_err(|_| Refusal::Unavailable)?;
        let payload = serde_json::value::to_raw_value(events).map_err(|_| Refusal::Unavailable)?;
        let signature = hmac::sign(
            app.settings.secret.as_bytes(),
            [
                "reverb:rust:v1\n",
                self.channel.as_str(),
                "\n",
                app.settings.id.as_str(),
                "\n",
                payload.get(),
            ],
        );
        let envelope = serde_json::to_vec(&Envelope {
            app: &app.settings.id,
            signature: &signature,
            payload: &payload,
        })
        .map_err(|_| Refusal::Unavailable)?;
        if envelope.len() > self.max_payload {
            return Err(Refusal::Unavailable);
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
            _ => Err(Refusal::Unavailable),
        }
    }

    fn deliver(&self, shared: &Shared, bytes: &[u8]) {
        if bytes.len() > self.max_payload {
            return;
        }
        let Ok(envelope) = serde_json::from_slice::<Envelope<'_>>(bytes) else {
            return;
        };
        let Some(app) = shared.app_by_id(envelope.app) else {
            return;
        };
        if !hmac::verify(
            app.settings.secret.as_bytes(),
            [
                "reverb:rust:v1\n",
                self.channel.as_str(),
                "\n",
                envelope.app,
                "\n",
                envelope.payload.get(),
            ],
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
            self.active
                .write()
                .unwrap_or_else(PoisonError::into_inner)
                .replace(active);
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
            self.active.write().unwrap_or_else(PoisonError::into_inner).take();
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
