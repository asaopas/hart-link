#![cfg(feature = "runtime")]

use std::time::{Duration, UNIX_EPOCH};

use hart_link::{
    Address, AttemptOutcome, ExchangeError, Frame, FrameKind, LinkBuilder, LinkEvent, Master,
    PhysicalLayer, Request, ResponseTimeouts, RetryPolicy,
    channel::{ByteChannel, ChannelError},
    trace::{ReplayChannel, ReplayLimits, Trace, TraceDirection, TraceRecord},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::{Instant, sleep, timeout},
};

fn address(master: Master) -> Address {
    Address::polling(1, master).unwrap()
}

fn request() -> Request {
    Request::new(address(Master::Primary), 1u8, vec![])
}

fn frame(kind: FrameKind, master: Master, value: u8) -> Vec<u8> {
    Frame {
        preambles: 5,
        kind,
        physical_layer: PhysicalLayer::Fsk,
        address: address(master),
        expansion: vec![],
        wire_command: 1,
        payload: vec![0, 0, 57, 0, 0, 0, value],
        repair: None,
    }
    .encode()
    .unwrap()
}

fn busy_reply() -> Vec<u8> {
    Frame {
        preambles: 5,
        kind: FrameKind::Response,
        physical_layer: PhysicalLayer::Fsk,
        address: address(Master::Primary),
        expansion: vec![],
        wire_command: 1,
        payload: vec![32, 0],
        repair: None,
    }
    .encode()
    .unwrap()
}

async fn expect_request(peer: &mut (impl tokio::io::AsyncRead + Unpin), request: &Request) {
    let expected = request.to_frame().unwrap().encode().unwrap();
    let mut incoming = vec![0; expected.len()];
    timeout(Duration::from_secs(2), peer.read_exact(&mut incoming))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(incoming, expected);
}

#[tokio::test(start_paused = true)]
async fn queue_timeout_and_cancellation_release_capacity() {
    let (stream, mut peer) = tokio::io::duplex(128);
    let (client, runner) = LinkBuilder::from_stream(stream)
        .config(hart_link::LinkConfig::default().with_queue_capacity(1))
        .build()
        .unwrap();
    let runner = tokio::spawn(runner.run());
    let active = client.start_default(request()).await.unwrap();
    expect_request(&mut peer, &request()).await;
    let cancelled = client.try_start_default(request()).unwrap();
    assert_eq!(client.snapshot().queued, 1);
    drop(cancelled);
    assert_eq!(client.snapshot().queued, 0);

    let began = Instant::now();
    let limit = Duration::from_millis(20);
    let queued = client
        .start(
            request(),
            client.default_queue_id(),
            RetryPolicy::single_attempt(limit, limit),
        )
        .await
        .unwrap();
    assert!(matches!(queued.wait().await, Err(ExchangeError::Deadline)));
    assert_eq!(began.elapsed(), limit);
    assert_eq!(client.snapshot().queued, 0);

    peer.write_all(&frame(FrameKind::Response, Master::Primary, 1))
        .await
        .unwrap();
    assert_eq!(active.wait().await.unwrap().data.last(), Some(&1));
    drop(client);
    runner.await.unwrap();
}

#[tokio::test]
async fn dropping_runner_finishes_queued_requests() {
    let (stream, _peer) = tokio::io::duplex(64);
    let (client, runner) = LinkBuilder::from_stream(stream).build().unwrap();
    let wait = client.try_start_default(request()).unwrap();
    drop(runner);
    assert!(matches!(
        wait.wait().await,
        Err(ExchangeError::RunnerStopped)
    ));
    assert!(client.try_start_default(request()).is_err());
    assert_eq!(client.snapshot().queued, 0);
}

#[tokio::test]
async fn raw_wake_requires_explicit_opt_in_even_for_an_admitted_read() {
    let (stream, _peer) = tokio::io::duplex(128);
    let (client, _runner) = LinkBuilder::from_stream(stream)
        .command_policy(hart_link::CommandPolicy::read_only())
        .build()
        .unwrap();
    let denied = client
        .start_with_prefix(
            request(),
            vec![0x55],
            client.default_queue_id(),
            RetryPolicy::default(),
        )
        .await;
    assert!(matches!(
        denied,
        Err(hart_link::StartError::TransmitPrefixDisabled)
    ));
    assert_eq!(client.snapshot().queued, 0);
    let malformed = Request::new(
        Address::Polling {
            node: 64,
            master: Master::Secondary,
        },
        1_u8,
        vec![],
    );
    assert!(matches!(
        client.try_start_default(malformed),
        Err(hart_link::StartError::Operation(
            hart_link::OperationError::Wire(hart_link::WireError::PollingAddress(64))
        ))
    ));
    assert_eq!(client.snapshot().queued, 0);
    let preamble = client
        .start_with_prefix(
            request(),
            vec![0xff; 4],
            client.default_queue_id(),
            RetryPolicy::default(),
        )
        .await
        .unwrap();
    assert_eq!(client.snapshot().queued, 1);
    drop(preamble);
}

#[tokio::test(start_paused = true)]
async fn dropping_last_waiter_interrupts_retry_backoff_without_another_send() {
    let (stream, mut peer) = tokio::io::duplex(128);
    let policy = RetryPolicy::default()
        .with_total_timeout(Duration::from_secs(20))
        .with_retry_delay(Duration::from_secs(10));
    let (client, runner) = LinkBuilder::from_stream(stream)
        .default_retry(policy)
        .build()
        .unwrap();
    let mut events = client.subscribe();
    let runner = tokio::spawn(runner.run());
    let pending = client.start_default(request()).await.unwrap();
    expect_request(&mut peer, &request()).await;
    peer.write_all(&busy_reply()).await.unwrap();
    loop {
        if matches!(events.recv().await.unwrap(), LinkEvent::Retrying { id, .. } if id == pending.id())
        {
            break;
        }
    }
    drop(pending);
    drop(client);
    timeout(Duration::from_millis(10), runner)
        .await
        .unwrap()
        .unwrap();
    let mut extra = Vec::new();
    peer.read_to_end(&mut extra).await.unwrap();
    assert_eq!(extra, [0_u8; 0]);
}

#[tokio::test(start_paused = true)]
async fn dropping_a_leader_does_not_cancel_a_retry_for_a_live_follower() {
    let (stream, mut peer) = tokio::io::duplex(128);
    let (client, runner) = LinkBuilder::from_stream(stream).build().unwrap();
    let leader = client.try_start_default(request()).unwrap();
    let follower = client.try_start_default(request()).unwrap();
    let runner = tokio::spawn(runner.run());
    expect_request(&mut peer, &request()).await;
    assert_eq!(client.snapshot().coalesced, 1);
    drop(leader);
    peer.write_all(&busy_reply()).await.unwrap();
    expect_request(&mut peer, &request()).await;
    peer.write_all(&frame(FrameKind::Response, Master::Primary, 27))
        .await
        .unwrap();
    assert_eq!(follower.wait().await.unwrap().data.last(), Some(&27));
    drop(client);
    runner.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn an_explicit_raw_wake_prefix_is_sent_only_once() {
    let (stream, mut peer) = tokio::io::duplex(128);
    let (client, runner) = LinkBuilder::from_stream(stream)
        .allow_raw_transmit_prefix(true)
        .build()
        .unwrap();
    let prefix = vec![0x55];
    let pending = client
        .start_with_prefix(
            request(),
            prefix.clone(),
            client.default_queue_id(),
            RetryPolicy::default(),
        )
        .await
        .unwrap();
    let runner = tokio::spawn(runner.run());
    let mut actual_prefix = [0];
    peer.read_exact(&mut actual_prefix).await.unwrap();
    assert_eq!(actual_prefix.as_slice(), prefix.as_slice());
    expect_request(&mut peer, &request()).await;
    peer.write_all(&busy_reply()).await.unwrap();
    expect_request(&mut peer, &request()).await;
    peer.write_all(&frame(FrameKind::Response, Master::Primary, 28))
        .await
        .unwrap();
    assert_eq!(pending.wait().await.unwrap().data.last(), Some(&28));
    drop(client);
    runner.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn aborted_runner_releases_active_and_coalesced_requests() {
    let (stream, mut peer) = tokio::io::duplex(64);
    let (client, runner) = LinkBuilder::from_stream(stream).build().unwrap();
    let first = client.try_start_default(request()).unwrap();
    let follower = client.try_start_default(request()).unwrap();
    let runner = tokio::spawn(runner.run());
    expect_request(&mut peer, &request()).await;
    assert_eq!(client.snapshot().coalesced, 1);
    runner.abort();
    assert!(runner.await.unwrap_err().is_cancelled());
    assert!(matches!(
        first.wait().await,
        Err(ExchangeError::RunnerStopped)
    ));
    assert!(matches!(
        follower.wait().await,
        Err(ExchangeError::RunnerStopped)
    ));
    assert_eq!(client.snapshot().queued, 0);
}

#[tokio::test(start_paused = true)]
async fn abort_after_a_known_action_was_sent_leaves_its_outcome_unknown() {
    let (stream, mut peer) = tokio::io::duplex(64);
    let (client, runner) = LinkBuilder::from_stream(stream).build().unwrap();
    let action = Request::new(address(Master::Primary), 42u8, vec![])
        .with_retry_safety(hart_link::OperationSafety::ReadOnly);
    let wait = client.try_start_default(action.clone()).unwrap();
    let runner = tokio::spawn(runner.run());
    expect_request(&mut peer, &action).await;
    runner.abort();
    assert!(runner.await.unwrap_err().is_cancelled());
    assert!(matches!(
        wait.wait().await,
        Err(ExchangeError::OutcomeUnknown(ChannelError::Closed))
    ));
}

#[tokio::test(start_paused = true)]
async fn deadline_during_partial_write_does_not_reuse_the_stream() {
    let (stream, mut peer) = tokio::io::duplex(1);
    let (client, runner) = LinkBuilder::from_stream(stream).build().unwrap();
    let short = Duration::from_millis(15);
    let write = client
        .start(
            Request::new(address(Master::Primary), 36u8, vec![]),
            client.default_queue_id(),
            RetryPolicy::single_attempt(short, short),
        )
        .await
        .unwrap();
    let next = client.try_start_default(request()).unwrap();
    let runner = tokio::spawn(runner.run());
    assert!(matches!(
        write.wait().await,
        Err(ExchangeError::OutcomeUnknown(ChannelError::Timeout(_)))
    ));
    assert!(matches!(
        next.wait().await,
        Err(ExchangeError::RunnerStopped)
    ));
    runner.await.unwrap();
    let mut received = Vec::new();
    peer.read_to_end(&mut received).await.unwrap();
    assert_eq!(received, [0xff]);
}

#[tokio::test(start_paused = true)]
async fn delayed_retry_reply_cannot_complete_the_next_job_during_guard() {
    let (stream, mut peer) = tokio::io::duplex(128);
    let policy = RetryPolicy::default().with_response_timeout(Duration::from_millis(20));
    let (client, runner) = LinkBuilder::from_stream(stream)
        .default_retry(policy)
        .build()
        .unwrap();
    let runner = tokio::spawn(runner.run());
    let first = client.start_default(request()).await.unwrap();
    expect_request(&mut peer, &request()).await;
    expect_request(&mut peer, &request()).await;
    peer.write_all(&frame(FrameKind::Response, Master::Primary, 1))
        .await
        .unwrap();
    assert_eq!(first.wait().await.unwrap().data.last(), Some(&1));

    let second = client.start_default(request()).await.unwrap();
    let mut byte = [0];
    assert!(
        timeout(Duration::from_millis(10), peer.read(&mut byte))
            .await
            .is_err()
    );
    peer.write_all(&frame(FrameKind::Response, Master::Primary, 2))
        .await
        .unwrap();
    expect_request(&mut peer, &request()).await;
    peer.write_all(&frame(FrameKind::Response, Master::Primary, 3))
        .await
        .unwrap();
    assert_eq!(second.wait().await.unwrap().data.last(), Some(&3));
    drop(client);
    runner.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn second_master_and_burst_in_a_shared_read_keep_their_own_routing() {
    let (stream, mut peer) = tokio::io::duplex(512);
    let (client, runner) = LinkBuilder::from_stream(stream)
        .exchange_diagnostics(true)
        .build()
        .unwrap();
    let mut events = client.subscribe();
    let pending = client.try_start_default(request()).unwrap();
    let runner = tokio::spawn(runner.run());
    expect_request(&mut peer, &request()).await;
    let mut batch = Request::new(address(Master::Secondary), 1u8, vec![])
        .to_frame()
        .unwrap()
        .encode()
        .unwrap();
    batch.extend(frame(FrameKind::Response, Master::Secondary, 99));
    batch.extend(frame(FrameKind::Response, Master::Primary, 17));
    batch.extend(frame(FrameKind::Burst, Master::Secondary, 42));
    peer.write_all(&batch).await.unwrap();
    assert_eq!(pending.wait().await.unwrap().data.last(), Some(&17));

    let mut burst_count = 0;
    let mut report = None;
    while let Ok(event) = events.try_recv() {
        match event {
            LinkEvent::Unsolicited(reply) => {
                assert_eq!(reply.data.last(), Some(&42));
                burst_count += 1;
            }
            LinkEvent::ExchangeDiagnosed(diagnostics) => report = Some(diagnostics),
            _ => {}
        }
    }
    assert_eq!(burst_count, 1);
    let report = report.unwrap();
    let attempt = &report.attempts[0];
    assert_eq!(attempt.unrelated_frames, 1);
    assert_eq!(attempt.unrelated_replies, 1);
    assert_eq!(attempt.outcome, AttemptOutcome::Reply(0));
    assert_eq!(attempt.received_bytes, batch.len());
    drop(client);
    runner.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn phase_timeouts_distinguish_silence_from_a_partial_reply() {
    let (stream, mut peer) = tokio::io::duplex(128);
    let (client, runner) = LinkBuilder::from_stream(stream)
        .exchange_diagnostics(true)
        .late_response_guard(Duration::ZERO)
        .default_retry(RetryPolicy::single_attempt(
            Duration::from_millis(100),
            Duration::from_secs(1),
        ))
        .response_timeouts(ResponseTimeouts {
            first_byte: Duration::from_millis(20),
            frame_completion: Duration::from_millis(10),
        })
        .build()
        .unwrap();
    let mut events = client.subscribe();
    let runner = tokio::spawn(runner.run());
    for (partial, elapsed, outcome) in [
        (false, 20, AttemptOutcome::NoBytes),
        (true, 15, AttemptOutcome::IncompleteFrame),
    ] {
        let pending = client.start_default(request()).await.unwrap();
        expect_request(&mut peer, &request()).await;
        let began = Instant::now();
        if partial {
            sleep(Duration::from_millis(5)).await;
            peer.write_all(&frame(FrameKind::Response, Master::Primary, 1)[..8])
                .await
                .unwrap();
        }
        assert!(matches!(
            pending.wait().await,
            Err(ExchangeError::ResponseTimeout)
        ));
        assert_eq!(began.elapsed(), Duration::from_millis(elapsed));
        let report = timeout(Duration::from_secs(1), async {
            loop {
                if let LinkEvent::ExchangeDiagnosed(report) = events.recv().await.unwrap() {
                    break report;
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(report.attempts[0].outcome, outcome);
        assert_eq!(
            report.attempts[0].first_byte_elapsed,
            partial.then(|| Duration::from_millis(5))
        );
    }
    drop(client);
    runner.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn trace_replays_delays_and_fragments_after_cancelled_reads() {
    let mut trace = Trace::new(8);
    for (delay, direction, bytes) in [
        (0, TraceDirection::Outbound, vec![1]),
        (20, TraceDirection::Inbound, vec![2, 3]),
        (35, TraceDirection::Inbound, vec![4]),
    ] {
        trace.push(TraceRecord {
            direction,
            timestamp: UNIX_EPOCH + Duration::from_millis(delay),
            bytes,
        });
    }
    let limits = ReplayLimits::default();
    let capture = trace.to_pcapng();
    assert!(matches!(
        ReplayChannel::from_pcapng(&capture[..capture.len() - 1], limits),
        Err(hart_link::trace::ReplayBuildError::InvalidCapture)
    ));
    for mut replay in [
        ReplayChannel::from_trace(&trace, limits).unwrap(),
        ReplayChannel::from_pcapng(&capture, limits).unwrap(),
    ] {
        let mut buffer = [0; 8];
        assert!(
            timeout(Duration::from_millis(1), replay.receive(&mut buffer))
                .await
                .is_err()
        );
        assert!(matches!(
            replay.send(&[0]).await,
            Err(ChannelError::Configuration(_))
        ));
        let began = Instant::now();
        replay.send(&[1]).await.unwrap();
        assert!(
            timeout(Duration::from_millis(5), replay.receive(&mut buffer))
                .await
                .is_err()
        );
        let count = replay.receive(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..count], [2, 3]);
        assert_eq!(began.elapsed(), Duration::from_millis(20));
        let count = replay.receive(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..count], [4]);
        assert_eq!(began.elapsed(), Duration::from_millis(35));
        assert!(replay.is_complete());
    }
}

#[cfg(feature = "hart-ip")]
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn hart_ip_keeps_an_idle_session_and_resumes_a_partial_publish() {
    use hart_link::ip::{
        IpPacket, IpPacketChannel, IpSession, MessageId, MessageType, PROTOCOL_VERSION_1,
        SessionOptions,
    };

    async fn read_packet(peer: &mut tokio::io::DuplexStream) -> IpPacket {
        let mut bytes = vec![0; IpPacket::HEADER_SIZE];
        peer.read_exact(&mut bytes).await.unwrap();
        let length = usize::from(u16::from_be_bytes([bytes[6], bytes[7]]));
        bytes.resize(length, 0);
        peer.read_exact(&mut bytes[IpPacket::HEADER_SIZE..])
            .await
            .unwrap();
        IpPacket::decode(&bytes, 256).unwrap()
    }

    fn packet(id: u8, sequence: u16, kind: MessageType, body: Vec<u8>) -> Vec<u8> {
        IpPacket {
            version: PROTOCOL_VERSION_1,
            message_type: kind,
            message_id: id,
            status: 0,
            sequence,
            body,
        }
        .encode()
        .unwrap()
    }

    let (stream, mut peer) = tokio::io::duplex(512);
    let mut session = IpSession::new(stream);
    let open = async {
        let message = read_packet(&mut peer).await;
        peer.write_all(&packet(
            message.message_id,
            message.sequence,
            MessageType::Response,
            vec![],
        ))
        .await
        .unwrap();
    };
    let (result, ()) = tokio::join!(session.open(SessionOptions::default()), open);
    result.unwrap();
    let id = u8::from(MessageId::TokenPassingPdu);
    let (client, runner) = LinkBuilder::new(IpPacketChannel::new(session, id))
        .build()
        .unwrap();
    let mut events = client.subscribe();
    let runner = tokio::spawn(runner.run());

    for value in [7, 8] {
        let pending = client.start_default(request()).await.unwrap();
        let message = timeout(Duration::from_secs(2), read_packet(&mut peer))
            .await
            .unwrap();
        assert_eq!(message.message_id, id);
        assert_ne!(message.body[0], 0xff);
        assert_eq!(message.body[1] & 0xc0, 0);
        assert_eq!(message.body.iter().fold(0, |sum, byte| sum ^ byte), 0);
        let response = frame(FrameKind::Response, Master::Secondary, value)[5..].to_vec();
        if value == 8 {
            peer.write_all(&packet(
                id,
                message.sequence.wrapping_sub(1),
                MessageType::Response,
                response.clone(),
            ))
            .await
            .unwrap();
        }
        peer.write_all(&packet(
            id,
            message.sequence,
            MessageType::Response,
            response,
        ))
        .await
        .unwrap();
        assert_eq!(pending.wait().await.unwrap().data.last(), Some(&value));
        if value == 7 {
            let publish = packet(
                id,
                0,
                MessageType::Publish,
                frame(FrameKind::Response, Master::Secondary, 42)[5..].to_vec(),
            );
            peer.write_all(&publish[..3]).await.unwrap();
            tokio::task::yield_now().await;
            // A new send cancels the idle read with three bytes already in its header.
            let pending = client.start_default(request()).await.unwrap();
            let next = timeout(Duration::from_secs(2), read_packet(&mut peer))
                .await
                .unwrap();
            peer.write_all(&publish[3..]).await.unwrap();
            let response = frame(FrameKind::Response, Master::Secondary, 9)[5..].to_vec();
            peer.write_all(&packet(id, next.sequence, MessageType::Response, response))
                .await
                .unwrap();
            assert_eq!(pending.wait().await.unwrap().data.last(), Some(&9));
        }
    }
    let mut publishes = 0;
    while let Ok(event) = events.try_recv() {
        if let LinkEvent::Unsolicited(reply) = event {
            assert_eq!(reply.data.last(), Some(&42));
            publishes += 1;
        }
    }
    assert_eq!(publishes, 1);
    drop(client);
    runner.await.unwrap();
}

#[cfg(feature = "tcp")]
#[tokio::test]
async fn tcp_reconnect_preserves_waiting_reads_without_replaying_indeterminate_writes() {
    use hart_link::channel::{ReconnectingTcpChannel, TcpOptions, TcpReconnectOptions};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let channel = ReconnectingTcpChannel::connect(
        listener.local_addr().unwrap().to_string(),
        TcpOptions::default(),
        TcpReconnectOptions {
            retry_delay: Duration::from_millis(80),
            ..TcpReconnectOptions::default()
        },
    )
    .await
    .unwrap();
    let (client, runner) = LinkBuilder::new(channel).build().unwrap();
    let mut events = client.subscribe();
    let write = Request::new(address(Master::Primary), 36u8, vec![]);
    let sent = client.try_start_default(write.clone()).unwrap();
    let read = client.try_start_default(request()).unwrap();
    let runner = tokio::spawn(runner.run());
    let (mut socket, _) = listener.accept().await.unwrap();
    expect_request(&mut socket, &write).await;
    drop(socket);
    assert!(matches!(
        sent.wait().await,
        Err(ExchangeError::OutcomeUnknown(_))
    ));

    let deadline = Duration::from_millis(10);
    let expires = client
        .start(
            request(),
            client.default_queue_id(),
            RetryPolicy::single_attempt(deadline, deadline),
        )
        .await
        .unwrap();
    assert!(matches!(expires.wait().await, Err(ExchangeError::Deadline)));

    let (mut socket, _) = timeout(Duration::from_secs(2), listener.accept())
        .await
        .unwrap()
        .unwrap();
    expect_request(&mut socket, &request()).await;
    socket
        .write_all(&frame(FrameKind::Response, Master::Primary, 7))
        .await
        .unwrap();
    assert_eq!(read.wait().await.unwrap().data.last(), Some(&7));
    assert_eq!(client.snapshot().queued, 0);
    let mut recovered = false;
    while let Ok(event) = events.try_recv() {
        recovered |= matches!(event, LinkEvent::ChannelRecovered);
    }
    assert!(recovered);
    drop(client);
    runner.await.unwrap();
}

#[cfg(feature = "tcp")]
#[tokio::test]
async fn tcp_reconnects_after_idle_eof_before_the_next_request() {
    use hart_link::channel::{ReconnectingTcpChannel, TcpOptions, TcpReconnectOptions};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let channel = ReconnectingTcpChannel::connect(
        listener.local_addr().unwrap().to_string(),
        TcpOptions::default(),
        TcpReconnectOptions {
            retry_delay: Duration::from_millis(5),
            ..TcpReconnectOptions::default()
        },
    )
    .await
    .unwrap();
    let (client, runner) = LinkBuilder::new(channel).build().unwrap();
    let runner = tokio::spawn(runner.run());
    let (idle, _) = listener.accept().await.unwrap();
    drop(idle);
    let (mut socket, _) = timeout(Duration::from_secs(2), listener.accept())
        .await
        .unwrap()
        .unwrap();
    let read = client.start_default(request()).await.unwrap();
    expect_request(&mut socket, &request()).await;
    socket
        .write_all(&frame(FrameKind::Response, Master::Primary, 8))
        .await
        .unwrap();
    assert_eq!(read.wait().await.unwrap().data.last(), Some(&8));
    drop(client);
    runner.await.unwrap();
}
