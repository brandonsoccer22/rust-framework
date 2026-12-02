//! A Reverb server for local development, which speaks the Pusher protocol that Laravel Echo
//! and `pusher-js` connect with.
//!
//! The server keeps its connections and channels in memory, in one process. Browsers connect to
//! `/app/{key}`, and applications publish events through the signed HTTP API under
//! `/apps/{id}`, as they do with any Reverb server.

mod api;
mod app;
#[cfg(feature = "scaling")]
mod broker;
mod channel;
mod commands;
mod connection;
mod frame;
mod message;
mod shards;
#[cfg(test)]
mod tests;
mod tls;

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::routing::{get, post};
use axum::serve::ListenerExt as _;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};

use self::app::App;
use self::channel::SocketId;
pub use self::commands::register;
use self::connection::Writers;
use self::frame::PusherError;
use crate::config::reverb::Reverb;

/// How long connections may take to close once the server stops.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(5);

/// How many activity lines may wait to be printed before the server drops new ones.
const LOG_CAPACITY: usize = 1024;

/// One validated application publication. The local path borrows the HTTP body fields.
#[cfg_attr(feature = "scaling", derive(serde::Serialize, serde::Deserialize))]
struct Publication<'a> {
    name: std::borrow::Cow<'a, str>,
    data: std::borrow::Cow<'a, str>,
    channels: Vec<String>,
    except: Option<std::borrow::Cow<'a, str>>,
}

impl Publication<'_> {
    fn deliver(&self, app: &App) {
        app.publish(&self.name, &self.data, &self.channels, self.except.as_deref());
    }
}

/// State that every request and connection shares.
struct Shared {
    apps: Vec<Arc<App>>,
    /// Becomes `true` when the server stops, which closes every connection.
    shutdown: watch::Sender<bool>,
    /// The turns connections take to write while a broadcast reaches many of them.
    writers: Arc<Writers>,
    #[cfg(feature = "scaling")]
    broker: Option<broker::Broker>,
}

/// The server's [`Writers`]. Connections take turns once nearly every CPU is busy writing, which
/// leaves the CPUs that aren't writing to reading connections and publishing.
fn writers() -> Writers {
    let cpus = std::thread::available_parallelism().map_or(4, usize::from);

    Writers::new((cpus / 2).max(2), (cpus * 3 / 4).max(2))
}

impl Shared {
    fn broker_ready(&self) -> bool {
        #[cfg(feature = "scaling")]
        if let Some(broker) = &self.broker {
            return broker.subscription().is_some();
        }
        true
    }

    fn app_by_key(&self, key: &str) -> Option<Arc<App>> {
        self.apps.iter().find(|app| app.settings.key == key).cloned()
    }

    fn app_by_id(&self, id: &str) -> Option<Arc<App>> {
        self.apps.iter().find(|app| app.settings.id == id).cloned()
    }
}

/// Serves `settings`' applications on `listener`, over TLS when `tls` is set, until `stop`
/// completes, then closes every connection.
async fn serve(
    listener: TcpListener,
    settings: &Reverb,
    tls: Option<Arc<rustls::ServerConfig>>,
    log: Log,
    stop: impl Future<Output = ()> + Send + 'static,
) -> std::io::Result<()> {
    #[cfg(not(feature = "scaling"))]
    if settings.scaling.is_some() {
        return Err(std::io::Error::other(
            "Reverb scaling requires the reverb-scaling Cargo feature",
        ));
    }
    #[cfg(feature = "scaling")]
    let (broker, subscriber) = match &settings.scaling {
        Some(config) => {
            let (broker, subscriber) = broker::Broker::connect(config, settings.max_request_size).await?;
            (Some(broker), Some(subscriber))
        }
        None => (None, None),
    };
    let shared = Arc::new(Shared {
        apps: settings
            .apps
            .iter()
            .map(|app| Arc::new(App::new(app.clone(), log.clone())))
            .collect(),
        shutdown: watch::Sender::new(false),
        writers: Arc::new(writers()),
        #[cfg(feature = "scaling")]
        broker,
    });
    let closing = Arc::clone(&shared);
    let router = router(Arc::clone(&shared), settings);
    let stopped = async move {
        stop.await;
        closing.shutdown.send_replace(true);
    };

    let server = async {
        match tls {
            None => {
                // Send each message as soon as it's written, rather than wait to fill a packet...
                let listener = listener.tap_io(|stream| {
                    let _ = stream.set_nodelay(true);
                });
                axum::serve(listener, router).with_graceful_shutdown(stopped).await?;
            }
            Some(config) => {
                let listener = tls::TlsListener::new(listener, config)?;
                axum::serve(listener, router).with_graceful_shutdown(stopped).await?;
            }
        }

        Ok::<(), std::io::Error>(())
    };
    #[cfg(feature = "scaling")]
    if let (Some(broker), Some(subscriber)) = (&shared.broker, subscriber) {
        tokio::select! {
            result = server => result?,
            () = broker.listen(&shared, subscriber) => unreachable!("running broker listener returned"),
        }
    } else {
        server.await?;
    }
    #[cfg(not(feature = "scaling"))]
    server.await?;

    // Upgraded connections outlive the HTTP server, so wait for them to send their close frames...
    let _ = tokio::time::timeout(CLOSE_TIMEOUT, shared.shutdown.closed()).await;

    Ok(())
}

fn router(shared: Arc<Shared>, settings: &Reverb) -> Router {
    let routes = Router::new()
        .route("/app/{key}", get(connection::upgrade))
        .route("/apps/{app}/events", post(api::events))
        .route("/apps/{app}/batch_events", post(api::batch_events))
        .route("/apps/{app}/connections", get(api::connections))
        .route("/apps/{app}/channels", get(api::channels))
        .route("/apps/{app}/channels/{channel}", get(api::channel))
        .route("/apps/{app}/channels/{channel}/users", get(api::channel_users))
        .route(
            "/apps/{app}/users/{user}/terminate_connections",
            post(api::terminate_user),
        )
        .route("/up", get(api::health))
        .layer(DefaultBodyLimit::max(settings.max_request_size))
        .with_state(shared);

    match settings.path.trim_matches('/') {
        "" => routes,
        path => Router::new().nest(&format!("/{path}"), routes),
    }
}

/// Where the server reports what happens on its connections, when `--debug` asks for it.
#[derive(Clone, Default)]
struct Log(Option<mpsc::Sender<Activity>>);

impl Log {
    fn new() -> (Self, mpsc::Receiver<Activity>) {
        let (sender, receiver) = mpsc::channel(LOG_CAPACITY);

        (Self(Some(sender)), receiver)
    }

    /// Records the activity `describe` returns, which runs only when the log is on.
    fn record(&self, describe: impl FnOnce() -> Activity) {
        if let Some(sender) = &self.0 {
            let _ = sender.try_send(describe());
        }
    }
}

/// Something that happened on the server.
#[derive(Debug)]
enum Activity {
    Opened {
        socket: SocketId,
    },
    Closed {
        socket: SocketId,
    },
    Subscribed {
        socket: SocketId,
        channel: String,
    },
    Unsubscribed {
        socket: SocketId,
        channel: String,
    },
    Whispered {
        socket: SocketId,
        event: String,
        channel: String,
        recipients: usize,
    },
    Published {
        event: String,
        channel: String,
        recipients: usize,
    },
    Failed {
        socket: SocketId,
        error: PusherError,
    },
}

impl Activity {
    fn is_failure(&self) -> bool {
        matches!(self, Self::Failed { .. })
    }
}

impl std::fmt::Display for Activity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let connections = |count: usize| match count {
            1 => "1 connection".to_owned(),
            count => format!("{count} connections"),
        };

        match self {
            Self::Opened { socket } => write!(f, "Connection `{socket}` opened."),
            Self::Closed { socket } => write!(f, "Connection `{socket}` closed."),
            Self::Subscribed { socket, channel } => write!(f, "Connection `{socket}` subscribed to `{channel}`."),
            Self::Unsubscribed { socket, channel } => {
                write!(f, "Connection `{socket}` unsubscribed from `{channel}`.")
            }
            Self::Whispered {
                socket,
                event,
                channel,
                recipients,
            } => write!(
                f,
                "Connection `{socket}` sent `{event}` on `{channel}` to {}.",
                connections(*recipients)
            ),
            Self::Published {
                event,
                channel,
                recipients,
            } => write!(
                f,
                "Event `{event}` published on `{channel}` to {}.",
                connections(*recipients)
            ),
            Self::Failed { socket, error } => write!(
                f,
                "Connection `{socket}` received error {}: {}",
                error.code(),
                error.message()
            ),
        }
    }
}
