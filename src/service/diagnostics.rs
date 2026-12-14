use std::time::Duration;

use super::{QueueId, RetryCause};
use crate::{Address, CommandCode};

/// Optional limits applied after the request has been sent.
///
/// Both limits remain inside the attempt's response timeout and the request's
/// absolute deadline. Timing describes delivery to the host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResponseTimeouts {
    /// Time to the first inbound byte, including echo or unrelated traffic.
    pub first_byte: Duration,
    /// Time allowed for a partial frame after its first observed fragment.
    pub frame_completion: Duration,
}

/// Outcome observed by the runner for one physical attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AttemptOutcome {
    /// A matching reply was accepted, including any device rejection code.
    Reply(u8),
    /// No bytes reached the host before the receive deadline.
    NoBytes,
    /// No matching response arrived before the receive deadline.
    NoMatchingReply,
    /// A candidate frame remained incomplete at the receive deadline.
    IncompleteFrame,
    /// A read or write failed.
    TransportError,
}

/// Host-side timings and decoder observations for one physical attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttemptDiagnostics {
    /// Why the attempt was started, if it was a retry.
    pub retry: Option<RetryCause>,
    /// Time from the start of transmission until the channel finished sending.
    pub send_elapsed: Option<Duration>,
    /// Time from the end of transmission until the first bytes reached the host.
    pub first_byte_elapsed: Option<Duration>,
    /// Time from the end of transmission until a matching frame was decoded.
    pub response_elapsed: Option<Duration>,
    /// Number of bytes received by the channel.
    pub received_bytes: usize,
    /// Number of echoes discarded.
    pub echoes: usize,
    /// Number of damaged frames rejected by the decoder.
    pub rejected_frames: usize,
    /// Number of solicited responses discarded as unrelated.
    pub unrelated_replies: usize,
    /// Valid wire frames that could not be decoded as device replies, such as a second master's request.
    pub unrelated_frames: usize,
    /// Number of unsolicited Burst frames routed during the attempt.
    pub burst_frames: usize,
    /// How the attempt ended.
    pub outcome: AttemptOutcome,
}

impl AttemptDiagnostics {
    pub(super) const fn new(retry: Option<RetryCause>) -> Self {
        Self {
            retry,
            send_elapsed: None,
            first_byte_elapsed: None,
            response_elapsed: None,
            received_bytes: 0,
            echoes: 0,
            rejected_frames: 0,
            unrelated_replies: 0,
            unrelated_frames: 0,
            burst_frames: 0,
            outcome: AttemptOutcome::TransportError,
        }
    }

    pub(super) fn timed_out(&mut self, buffered_len: usize) {
        self.outcome = if self.received_bytes == 0 {
            AttemptOutcome::NoBytes
        } else if buffered_len > 0 {
            AttemptOutcome::IncompleteFrame
        } else {
            AttemptOutcome::NoMatchingReply
        };
    }
}

/// Report for a selected request. Coalesced followers share its physical attempts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExchangeDiagnostics {
    /// Request identifier from the link event stream.
    pub id: u64,
    /// Selected queue.
    pub queue: QueueId,
    /// Target HART address.
    pub address: Address,
    /// Logical command number.
    pub command: CommandCode,
    /// Time spent waiting for admission and scheduling.
    pub queue_elapsed: Duration,
    /// Time from scheduling until the exchange completed or failed.
    pub exchange_elapsed: Duration,
    /// Physical attempts in execution order.
    pub attempts: Vec<AttemptDiagnostics>,
    /// Stable error reason, when the runner returned an exchange error.
    pub failure: Option<&'static str>,
}
