//! Asynchronous byte channels with no HART-specific logic.

use core::{future::Future, pin::Pin};

use thiserror::Error;

#[cfg(feature = "serial")]
mod serial;
mod stream;
#[cfg(feature = "tcp")]
mod tcp;

#[cfg(feature = "serial")]
pub use serial::{SerialChannel, SerialOptions};
pub use stream::StreamChannel;
#[cfg(feature = "tcp")]
pub use tcp::{
    DEFAULT_CONNECT_TIMEOUT, MAXIMUM_TCP_CONFIGURATION_DURATION, ReconnectingTcpChannel,
    TcpChannel, TcpOptions, TcpReconnectOptions,
};

/// Type-erased future returned by a channel operation.
pub type ChannelFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, ChannelError>> + Send + 'a>>;

/// Transport-channel error.
#[derive(Debug, Error)]
pub enum ChannelError {
    /// The operating system returned an I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// The serial-port driver rejected the operation.
    #[cfg(feature = "serial")]
    #[error("serial-port error: {0}")]
    Serial(#[from] tokio_serial::Error),
    /// The connection closed before the exchange completed.
    #[error("channel closed by the remote peer")]
    Closed,
    /// A transport operation exceeded its explicit deadline.
    #[error("channel {0} timeout expired")]
    Timeout(&'static str),
    /// The channel rejected an invalid configuration.
    #[error("invalid channel configuration: {0}")]
    Configuration(&'static str),
    /// A transport-specific protocol rejected a packet or session transition.
    #[error("transport protocol error: {0}")]
    Protocol(String),
}

/// Sequential byte stream with a single-owner guarantee.
///
/// `receive` must be cancellation-safe: dropping its future before completion must not consume
/// bytes or corrupt framing. The runner may cancel an idle read when queued work becomes ready.
/// [`ChannelError::Timeout`] and [`std::io::ErrorKind::TimedOut`] returned by `receive` are treated
/// as a missing response, so a read-only request may use its configured transport retry budget.
/// Other receive errors require recovery or stop the runner because the byte-stream state is no
/// longer known.
/// A cancelled or timed-out `send` is indeterminate. The runner must stop or replace the
/// underlying connection before sending any further commands.
pub trait ByteChannel: Send {
    /// Sends the complete chunk or returns an error.
    fn send<'a>(&'a mut self, bytes: &'a [u8]) -> ChannelFuture<'a, ()>;

    /// Receives the next nonempty chunk into the supplied buffer.
    fn receive<'a>(&'a mut self, buffer: &'a mut [u8]) -> ChannelFuture<'a, usize>;

    /// Flushes transport buffers when supported.
    fn flush(&mut self) -> ChannelFuture<'_, ()>;

    /// Replaces a failed stream with a fresh connection after an indeterminate I/O result.
    ///
    /// Return `Ok(false)` when recovery is unsupported. Recovery must never replay a request
    /// or reuse the failed stream. The runner stops if recovery returns an error.
    fn recover(&mut self) -> ChannelFuture<'_, bool> {
        Box::pin(async { Ok(false) })
    }
}
