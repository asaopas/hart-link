use core::time::Duration;

use socket2::{SockRef, TcpKeepalive};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, ToSocketAddrs},
    time::{sleep, timeout},
};

use crate::channel::{ByteChannel, ChannelError, ChannelFuture};

/// Default upper bound for establishing a transparent TCP connection.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Hard upper bound for connect and keepalive configuration durations.
pub const MAXIMUM_TCP_CONFIGURATION_DURATION: Duration = Duration::from_hours(24);

/// Settings for a transparent TCP-to-serial gateway.
#[derive(Debug, Clone, Copy)]
pub struct TcpOptions {
    /// Allows small packets without Nagle delay.
    pub no_delay: bool,
    /// TCP keepalive interval when supported by the system.
    pub keepalive: Option<Duration>,
}

/// Limits for transparent TCP recovery after a connection fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpReconnectOptions {
    /// Maximum connection attempts per outage.
    pub attempts: core::num::NonZeroU8,
    /// Timeout for each connection attempt, including name resolution.
    pub connect_timeout: Duration,
    /// Minimum delay between attempts, including the first after a disconnect.
    pub retry_delay: Duration,
    /// Optional gateway settling time after each successful connection.
    pub settle: Duration,
}

impl Default for TcpReconnectOptions {
    fn default() -> Self {
        Self {
            attempts: core::num::NonZeroU8::new(8).unwrap(),
            connect_timeout: Duration::from_secs(3),
            retry_delay: Duration::from_secs(1),
            settle: Duration::ZERO,
        }
    }
}

impl TcpReconnectOptions {
    /// Rejects settings that would stall a link for an implausibly long interval.
    pub fn validate(self) -> Result<(), ChannelError> {
        let recovery_budget = (self.connect_timeout.saturating_add(self.retry_delay))
            .saturating_mul(u32::from(self.attempts.get()))
            .saturating_add(self.settle);
        if self.connect_timeout.is_zero() || recovery_budget > MAXIMUM_TCP_CONFIGURATION_DURATION {
            return Err(ChannelError::Configuration(
                "invalid TCP recovery time budget",
            ));
        }
        Ok(())
    }
}

/// Transparent TCP channel that can replace a failed connection without replacing the runner.
#[derive(Debug)]
pub struct ReconnectingTcpChannel {
    address: String,
    channel: Option<TcpChannel>,
    tcp: TcpOptions,
    recovery: TcpReconnectOptions,
}

impl ReconnectingTcpChannel {
    /// Connects once and enables bounded recovery for subsequent disconnections.
    pub async fn connect(
        address: impl Into<String>,
        tcp: TcpOptions,
        recovery: TcpReconnectOptions,
    ) -> Result<Self, ChannelError> {
        recovery.validate()?;
        let address = address.into();
        let channel =
            TcpChannel::connect_with_timeout(address.as_str(), tcp, recovery.connect_timeout)
                .await?;
        if !recovery.settle.is_zero() {
            sleep(recovery.settle).await;
        }
        Ok(Self {
            address,
            channel: Some(channel),
            tcp,
            recovery,
        })
    }
}

impl ByteChannel for ReconnectingTcpChannel {
    fn send<'a>(&'a mut self, bytes: &'a [u8]) -> ChannelFuture<'a, ()> {
        Box::pin(async move {
            self.channel
                .as_mut()
                .ok_or(ChannelError::Closed)?
                .send(bytes)
                .await
        })
    }

    fn receive<'a>(&'a mut self, buffer: &'a mut [u8]) -> ChannelFuture<'a, usize> {
        Box::pin(async move {
            self.channel
                .as_mut()
                .ok_or(ChannelError::Closed)?
                .receive(buffer)
                .await
        })
    }

    fn flush(&mut self) -> ChannelFuture<'_, ()> {
        Box::pin(async move {
            self.channel
                .as_mut()
                .ok_or(ChannelError::Closed)?
                .flush()
                .await
        })
    }

    fn recover(&mut self) -> ChannelFuture<'_, bool> {
        Box::pin(async move {
            self.channel = None;
            let mut last_error = ChannelError::Closed;
            for _ in 0..self.recovery.attempts.get() {
                if !self.recovery.retry_delay.is_zero() {
                    sleep(self.recovery.retry_delay).await;
                }
                match TcpChannel::connect_with_timeout(
                    self.address.as_str(),
                    self.tcp,
                    self.recovery.connect_timeout,
                )
                .await
                {
                    Ok(channel) => {
                        if !self.recovery.settle.is_zero() {
                            sleep(self.recovery.settle).await;
                        }
                        self.channel = Some(channel);
                        return Ok(true);
                    }
                    Err(error) => last_error = error,
                }
            }
            Err(last_error)
        })
    }
}

impl Default for TcpOptions {
    fn default() -> Self {
        Self {
            no_delay: true,
            keepalive: Some(Duration::from_secs(30)),
        }
    }
}

impl TcpOptions {
    /// Enables or disables the Nagle algorithm.
    pub const fn with_no_delay(mut self, no_delay: bool) -> Self {
        self.no_delay = no_delay;
        self
    }

    /// Sets the TCP keepalive interval, or disables keepalive with `None`.
    pub const fn with_keepalive(mut self, keepalive: Option<Duration>) -> Self {
        self.keepalive = keepalive;
        self
    }

    /// Rejects keepalive settings that are zero or implausibly large.
    pub fn validate(self) -> Result<(), ChannelError> {
        if let Some(keepalive) = self.keepalive {
            if keepalive.is_zero() {
                return Err(ChannelError::Configuration(
                    "TCP keepalive interval must be greater than zero",
                ));
            }
            if keepalive > MAXIMUM_TCP_CONFIGURATION_DURATION {
                return Err(ChannelError::Configuration(
                    "TCP keepalive interval exceeds the supported limit",
                ));
            }
        }
        Ok(())
    }
}

/// Transparent byte channel over TCP.
#[derive(Debug)]
pub struct TcpChannel {
    stream: TcpStream,
}

impl TcpChannel {
    /// Opens a connection to the serial gateway.
    pub async fn connect(
        address: impl ToSocketAddrs,
        options: TcpOptions,
    ) -> Result<Self, ChannelError> {
        Self::connect_with_timeout(address, options, DEFAULT_CONNECT_TIMEOUT).await
    }

    /// Opens a connection with an explicit end-to-end connect timeout.
    pub async fn connect_with_timeout(
        address: impl ToSocketAddrs,
        options: TcpOptions,
        connect_timeout: Duration,
    ) -> Result<Self, ChannelError> {
        options.validate()?;
        if connect_timeout.is_zero() {
            return Err(ChannelError::Configuration(
                "TCP connect timeout must be greater than zero",
            ));
        }
        if connect_timeout > MAXIMUM_TCP_CONFIGURATION_DURATION {
            return Err(ChannelError::Configuration(
                "TCP connect timeout exceeds the supported limit",
            ));
        }
        let stream = timeout(connect_timeout, TcpStream::connect(address))
            .await
            .map_err(|_| ChannelError::Timeout("connect"))??;
        stream.set_nodelay(options.no_delay)?;
        let socket = SockRef::from(&stream);
        if let Some(interval) = options.keepalive {
            socket.set_keepalive(true)?;
            socket.set_tcp_keepalive(
                &TcpKeepalive::new()
                    .with_time(interval)
                    .with_interval(interval),
            )?;
        } else {
            socket.set_keepalive(false)?;
        }
        Ok(Self { stream })
    }

    /// Wraps an already connected stream.
    pub const fn from_stream(stream: TcpStream) -> Self {
        Self { stream }
    }

    /// Returns a reference to the underlying stream.
    pub const fn stream(&self) -> &TcpStream {
        &self.stream
    }
}

impl ByteChannel for TcpChannel {
    fn send<'a>(&'a mut self, bytes: &'a [u8]) -> ChannelFuture<'a, ()> {
        Box::pin(async move {
            self.stream.write_all(bytes).await?;
            self.stream.flush().await?;
            Ok(())
        })
    }

    fn receive<'a>(&'a mut self, buffer: &'a mut [u8]) -> ChannelFuture<'a, usize> {
        Box::pin(async move {
            let read = self.stream.read(buffer).await?;
            if read == 0 {
                return Err(ChannelError::Closed);
            }
            Ok(read)
        })
    }

    fn flush(&mut self) -> ChannelFuture<'_, ()> {
        Box::pin(async move {
            self.stream.flush().await?;
            Ok(())
        })
    }
}
