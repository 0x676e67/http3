// identity_op: we write out how test values are computed
#![allow(clippy::identity_op)]

use std::{assert_matches, borrow::BorrowMut, time::Duration};

use bytes::{Buf, Bytes, BytesMut};
use futures_util::{FutureExt as _, future};
use http::{HeaderValue, Request, Response, StatusCode};
use tokio::sync::oneshot::{self};

use super::{Pair, http3_quinn, init_tracing};
use crate::{
    client,
    client::SendRequest,
    config::Config,
    error::{Code, ConnectionError, LocalError, StreamError},
    proto::{
        coding::{Decode as _, Encode as _},
        frame::{self, Frame, FrameType, Settings},
        headers::Header,
        push::PushId,
        stream::StreamType,
        varint::VarInt,
    },
    qpack,
    quic::{self, ConnectionErrorIncoming, SendStream},
    server,
    shared_state::ConnectionState,
    tests::{get_stream_blocking, goaway_published},
};

#[tokio::test]
async fn cancelled_write_flushes_before_next_frame() {
    const BODY_LEN: usize = 4 * 1024 * 1024;

    let mut pair = Pair::default();
    let server = pair.server_inner();
    let client = async {
        let mut connection = pair.client().await;
        let mut stream = future::poll_fn(|cx| {
            <http3_quinn::Connection as quic::OpenStreams<Bytes>>::poll_open_bidi(
                &mut connection,
                cx,
            )
        })
        .await
        .unwrap();

        // The peer has not read yet; its flow-control window cannot hold the whole frame.
        {
            let mut first = std::pin::pin!(crate::stream::write(
                &mut stream,
                Frame::Data(Bytes::from(vec![7; BODY_LEN])),
            ));
            future::poll_fn(|cx| match std::future::Future::poll(first.as_mut(), cx) {
                std::task::Poll::Pending => std::task::Poll::Ready(()),
                std::task::Poll::Ready(result) => {
                    panic!("first write unexpectedly completed: {result:?}")
                }
            })
            .await;
        }

        crate::stream::write(&mut stream, Frame::Data(Bytes::from_static(b"tail")))
            .await
            .unwrap();
        future::poll_fn(|cx| stream.poll_finish(cx)).await.unwrap();
        (connection, stream)
    };
    let peer = async {
        let connection = server.accept().await.unwrap().await.unwrap();
        let (_send, mut recv) = connection.accept_bi().await.unwrap();
        recv.read_to_end(BODY_LEN + 64).await.unwrap()
    };

    let (received, _client) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(peer, client)
    })
    .await
    .unwrap();
    let mut expected = BytesMut::new();
    Frame::Data(Bytes::from(vec![7; BODY_LEN])).encode_with_payload(&mut expected);
    Frame::Data(Bytes::from_static(b"tail")).encode_with_payload(&mut expected);
    assert_eq!(received, expected);
}

#[tokio::test]
async fn quic_finish_flushes_buffered_frame() {
    let mut pair = Pair::default();
    let server = pair.server_inner();
    let client = async {
        let mut connection = pair.client().await;
        let mut stream = future::poll_fn(|cx| {
            <http3_quinn::Connection as quic::OpenStreams<Bytes>>::poll_open_bidi(
                &mut connection,
                cx,
            )
        })
        .await
        .unwrap();
        stream
            .send_data(Frame::Data(Bytes::from_static(b"payload")))
            .unwrap();
        future::poll_fn(|cx| stream.poll_finish(cx)).await.unwrap();
        (connection, stream)
    };
    let peer = async {
        let connection = server.accept().await.unwrap().await.unwrap();
        let (_send, mut recv) = connection.accept_bi().await.unwrap();
        recv.read_to_end(128).await.unwrap()
    };

    let (received, _client) =
        tokio::time::timeout(Duration::from_secs(5), async { tokio::join!(peer, client) })
            .await
            .unwrap();
    assert_eq!(received, b"\x00\x07payload");
}

#[tokio::test]
async fn connect() {
    let mut pair = Pair::default();
    let mut server = pair.server();

    let client_fut = async {
        let (mut drive, _client) = client::new(pair.client().await).await.expect("client init");
        assert_matches!(
            future::poll_fn(|cx| drive.poll_close(cx)).await,
            ConnectionError::Remote(ConnectionErrorIncoming::ApplicationClose{
                error_code: code,
                ..
            }) if code == Code::H3_NO_ERROR.value()
        );
    };

    let server_fut = async {
        let conn = server.next().await;
        let _server = server::Connection::new(conn).await.unwrap();
    };

    tokio::select!(() = server_fut => (), () = client_fut => panic!("client resolved first"));
}

#[tokio::test]
async fn accept_request_end_on_client_close() {
    let mut pair = Pair::default();
    let mut server = pair.server();
    let client = pair.client();
    let (tx, rx) = oneshot::channel::<()>();
    let client_fut = async move {
        let client = client.await;
        let (driver, _client) = client::new(client).await.expect("client init");
        rx.await.unwrap();
        // The driver owns the connection even while a sender is still alive.
        drop(driver);
    };

    let server_fut = async {
        let conn = server.next().await;
        let mut incoming = server::Connection::new(conn).await.unwrap();
        tx.send(()).unwrap();
        assert_matches!(
            incoming.accept().await.err().unwrap(),
            ConnectionError::Remote(ConnectionErrorIncoming::ApplicationClose{error_code: code, ..})
            if code == Code::H3_NO_ERROR.value()
        );
    };
    tokio::join!(server_fut, client_fut);
}

#[tokio::test]
async fn server_drop_close() {
    init_tracing();
    let mut pair = Pair::default();
    let mut server = pair.server();

    let server_fut = async {
        let conn = server.next().await;
        let _ = server::Connection::new(conn).await.unwrap();
    };

    let client_fut = async {
        let (mut conn, mut send) = client::new(pair.client().await).await.expect("client init");
        let request_fut = async move {
            let mut request_stream = send
                .send_request(Request::get("http://no.way").body(()).unwrap())
                .await
                .unwrap();
            let response = request_stream.recv_response().await;

            assert_matches!(
                response.unwrap_err(),
                StreamError::ConnectionError(ConnectionError::Remote(ConnectionErrorIncoming::ApplicationClose{
                    error_code: code,
                    ..
                }))
                if code == Code::H3_NO_ERROR.value()
            );
        };

        let drive_fut = async {
            let drive = future::poll_fn(|cx| conn.poll_close(cx)).await;
            assert_matches!(drive, ConnectionError::Remote(ConnectionErrorIncoming::ApplicationClose{
                error_code: code,
                ..
            }) if code == Code::H3_NO_ERROR.value());
        };
        tokio::join! {request_fut,drive_fut}
    };
    tokio::join!(server_fut, client_fut);
}

// In this test the client calls send_data() without doing a finish(),
// i.e client keeps the body stream open. And client expects server to
// read_data() and send a response
#[tokio::test]
async fn server_send_data_without_finish() {
    let mut pair = Pair::default();
    let mut server = pair.server();

    let client_fut = async {
        let (_driver, mut send_request) = client::new(pair.client().await).await.unwrap();

        let mut req = send_request
            .send_request(Request::get("http://no.way").body(()).unwrap())
            .await
            .unwrap();
        let data = vec![0; 100];
        req.send_data(bytes::Bytes::copy_from_slice(&data))
            .await
            .unwrap();
        let _ = req.recv_response().await.unwrap();
    };

    let server_fut = async {
        let conn = server.next().await;
        let mut incoming = server::Connection::new(conn).await.unwrap();
        let request_resolver = incoming.accept().await.unwrap().unwrap();
        let (_, mut stream) = request_resolver.resolve_request().await.unwrap();
        let mut data = stream.recv_data().await.unwrap().unwrap();
        let data = data.copy_to_bytes(data.remaining());
        assert_eq!(data.len(), 100);
        response(stream).await;
        server.endpoint.wait_idle().await;
    };

    tokio::join!(server_fut, client_fut);
}

#[tokio::test]
async fn client_stays_open_after_last_sender_drop() {
    init_tracing();
    let mut pair = Pair::default();
    let mut server = pair.server();

    let server_fut = async {
        let conn = server.next().await;
        let mut incoming = server::Connection::new(conn).await.unwrap();

        let (_, mut stream) = incoming
            .accept()
            .await
            .unwrap()
            .unwrap()
            .resolve_request()
            .await
            .unwrap();
        stream.stop_stream(Code::H3_REQUEST_CANCELLED);

        let (_, mut stream) = incoming
            .accept()
            .await
            .unwrap()
            .unwrap()
            .resolve_request()
            .await
            .unwrap();
        stream.stop_stream(Code::H3_REQUEST_CANCELLED);

        assert_matches!(
            incoming.accept().await.err().unwrap(),
            ConnectionError::Remote(ConnectionErrorIncoming::ApplicationClose{
                error_code: code,
                ..
            }) if code == Code::H3_NO_ERROR.value()
        );
    };

    let client_fut = async {
        let (mut conn, mut send1) = client::new(pair.client().await).await.expect("client init");
        let mut send2 = send1.clone();
        let mut request_stream_1 = send1
            .send_request(Request::get("http://no.way").body(()).unwrap())
            .await
            .unwrap();

        assert_matches!(
            request_stream_1.recv_response().await,
            Err(StreamError::RemoteTerminate{
                code
            }) if code == Code::H3_REQUEST_CANCELLED.value()
        );

        request_stream_1.finish().await.unwrap();

        let mut request_stream_2 = send2
            .send_request(Request::get("http://no.way").body(()).unwrap())
            .await
            .unwrap();

        assert_matches!(
            request_stream_2.recv_response().await,
            Err(StreamError::RemoteTerminate{
                code
            }) if code == Code::H3_REQUEST_CANCELLED.value()
        );
        request_stream_2.finish().await.unwrap();

        drop(send1);
        drop(send2);

        assert!(futures_util::poll!(future::poll_fn(|cx| conn.poll_close(cx))).is_pending());
        assert!(request_stream_1.get_conn_error().is_none());
        drop(conn);
    };

    tokio::join!(server_fut, client_fut);
}

#[tokio::test]
async fn settings_exchange_client() {
    //= https://www.rfc-editor.org/rfc/rfc9114#section-3.2
    //= type=test
    //# After the QUIC connection is
    //# established, a SETTINGS frame MUST be sent by each endpoint as the
    //# initial frame of their respective HTTP control stream.

    init_tracing();
    let mut pair = Pair::default();
    let mut server = pair.server();

    let client_fut = async {
        let (mut conn, client) = client::new(pair.client().await).await.expect("client init");
        let settings_change = async {
            for _ in 0..10 {
                let settings = client.settings();
                if settings.max_field_section_size == 12
                    && settings.enable_datagram
                    && settings.enable_extended_connect
                {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            panic!("peer's settings didn't change");
        };

        let drive = async move {
            assert_matches!(future::poll_fn(|cx| conn.poll_close(cx)).await,
            ConnectionError::Remote(ConnectionErrorIncoming::ApplicationClose{
                error_code: code,
                ..
            }) if code == Code::H3_NO_ERROR.value());
        };

        tokio::select! { _ = settings_change => (), _ = drive => panic!("driver resolved first") };
    };

    let server_fut = async {
        let conn = server.next().await;
        let mut incoming = server::builder()
            .max_field_section_size(12)
            .enable_datagram(true)
            .enable_extended_connect(true)
            .build(conn)
            .await
            .unwrap();
        incoming.accept().await.unwrap()
    };

    tokio::select! { _ = server_fut => panic!("server resolved first"), _ = client_fut => () };
}

#[tokio::test]
async fn settings_exchange_server() {
    //= https://www.rfc-editor.org/rfc/rfc9114#section-3.2
    //= type=test
    //# After the QUIC connection is
    //# established, a SETTINGS frame MUST be sent by each endpoint as the
    //# initial frame of their respective HTTP control stream.

    init_tracing();
    let mut pair = Pair::default();
    let mut server = pair.server();

    let client_fut = async {
        let (mut conn, _client) = client::builder()
            .max_field_section_size(12)
            .build::<_, _, Bytes>(pair.client().await)
            .await
            .expect("client init");
        let drive = async move {
            assert_matches!(
                future::poll_fn(|cx| conn.poll_close(cx)).await,
                ConnectionError::Remote(ConnectionErrorIncoming::ApplicationClose{
                    error_code: code,
                    ..
                }) if code == Code::H3_NO_ERROR.value()
            );
        };

        drive.await;
    };

    let server_fut = async {
        let conn = server.next().await;
        let mut incoming = server::Connection::new(conn).await.unwrap();

        let state = incoming.inner.shared.clone();
        let accept = async { incoming.accept().await.unwrap() };

        let settings_change = async {
            for _ in 0..10 {
                if state.settings().max_field_section_size == 12 {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            panic!("peer's max_field_section_size didn't change");
        };
        tokio::select! { _ = accept => panic!("server resolved first"), _ = settings_change => () };
    };

    tokio::join!(server_fut, client_fut);
}

#[tokio::test]
async fn client_error_on_bidi_recv() {
    let mut pair = Pair::default();
    let server = pair.server();

    let client_fut = async {
        let (mut conn, mut send) = client::new(pair.client().await).await.expect("client init");

        //= https://www.rfc-editor.org/rfc/rfc9114#section-6.1
        //= type=test
        //# Clients MUST treat
        //# receipt of a server-initiated bidirectional stream as a connection
        //# error of type H3_STREAM_CREATION_ERROR unless such an extension has
        //# been negotiated.
        let driver = future::poll_fn(|cx| conn.poll_close(cx));
        assert_matches!(
            driver.await,
            ConnectionError::Local {
                error: LocalError::Application {
                    code: Code::H3_STREAM_CREATION_ERROR,
                    reason: reason_string
                }
            } if reason_string.starts_with("client received a server-initiated bidirectional stream")
        );
        assert_matches!(send.send_request(Request::get("http://no.way").body(()).unwrap())
            .await.map(|_| ()).unwrap_err(),
            StreamError::ConnectionError(
                ConnectionError::Local { error: LocalError::Application { code: Code::H3_STREAM_CREATION_ERROR, reason: reason_string } }
            )
            if reason_string.starts_with("client received a server-initiated bidirectional stream")
        );
    };

    let server_fut = async {
        let connection = server.endpoint.accept().await.unwrap().await.unwrap();
        let (mut send, _recv) = connection.open_bi().await.unwrap();
        for _ in 0..100 {
            match send.write(b"I'm not really a server").await {
                Err(quinn::WriteError::ConnectionLost(
                    quinn::ConnectionError::ApplicationClosed(quinn::ApplicationClose {
                        error_code,
                        ..
                    }),
                )) if Code::H3_STREAM_CREATION_ERROR == error_code.into_inner() => return,
                Err(e) => panic!("got err: {}", e),
                Ok(_) => (),
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("did not get the expected error");
    };

    tokio::join!(server_fut, client_fut);
}

#[tokio::test]
async fn client_accepts_late_control_streams_after_driver_wake() {
    use std::{
        sync::Arc,
        task::{Context, Poll, Wake, Waker},
    };

    use tokio::sync::Notify;

    struct DriverWake(Notify);

    impl Wake for DriverWake {
        fn wake(self: Arc<Self>) {
            self.0.notify_one();
        }
    }

    let mut pair = Pair::default();
    let server = pair.server();
    let (ready_tx, ready_rx) = oneshot::channel();
    let (settings_tx, settings_rx) = oneshot::channel();

    let client_fut = async {
        let (mut driver, _sender) = client::builder()
            .send_grease(false)
            .build::<_, _, Bytes>(pair.client().await)
            .await
            .unwrap();
        let wake = Arc::new(DriverWake(Notify::new()));
        let waker = Waker::from(wake.clone());
        assert!(
            driver
                .poll_close(&mut Context::from_waker(&waker))
                .is_pending()
        );
        ready_tx.send(()).unwrap();

        // Only the registered driver waker may trigger another poll. The peer
        // creates its first control stream after the initial accept was Pending.
        loop {
            wake.0.notified().await;
            assert!(
                driver
                    .poll_close(&mut Context::from_waker(&waker))
                    .is_pending()
            );
            if driver.settings().max_field_section_size == 12 {
                break;
            }
        }
        settings_tx.send(()).unwrap();

        let error = loop {
            wake.0.notified().await;
            if let Poll::Ready(error) = driver.poll_close(&mut Context::from_waker(&waker)) {
                break error;
            }
        };
        assert_matches!(
            error,
            ConnectionError::Local {
                error: LocalError::Application {
                    code: Code::H3_STREAM_CREATION_ERROR,
                    ..
                }
            }
        );
    };

    let server_fut = async {
        let conn = server.endpoint.accept().await.unwrap().await.unwrap();
        ready_rx.await.unwrap();
        let mut control = conn.open_uni().await.unwrap();
        let mut settings = Settings::default();
        settings
            .insert(crate::proto::frame::SettingId::MAX_HEADER_LIST_SIZE, 12)
            .unwrap();
        let mut encoded = BytesMut::new();
        StreamType::CONTROL.encode(&mut encoded);
        Frame::<Bytes>::Settings(settings).encode(&mut encoded);
        control.write_all(&encoded).await.unwrap();

        settings_rx.await.unwrap();
        let mut duplicate = conn.open_uni().await.unwrap();
        encoded.clear();
        StreamType::CONTROL.encode(&mut encoded);
        duplicate.write_all(&encoded).await.unwrap();
        // Keep both critical streams open: rejection must be for the duplicate,
        // not an incidental FIN or reset.
        // https://www.rfc-editor.org/rfc/rfc9114.html#section-6.2.1
        conn.closed().await;
    };

    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(server_fut, client_fut);
    })
    .await
    .expect("late control streams did not wake the client driver");
}

#[tokio::test]
async fn two_control_streams() {
    init_tracing();
    let mut pair = Pair::default();
    let mut server = pair.server();

    let client_fut = async {
        let connection = pair.client_inner().await;

        //= https://www.rfc-editor.org/rfc/rfc9114#section-6.2.1
        //= type=test
        //# Only one control stream per peer is permitted;
        //# receipt of a second stream claiming to be a control stream MUST be
        //# treated as a connection error of type H3_STREAM_CREATION_ERROR.
        for _ in 0..=1 {
            let mut control_stream = connection.open_uni().await.unwrap();
            let mut buf = BytesMut::new();
            StreamType::CONTROL.encode(&mut buf);
            control_stream.write_all(&buf[..]).await.unwrap();
        }

        tokio::time::sleep(Duration::from_secs(10)).await;
    };

    let server_fut = async {
        let conn = server.next().await;
        let mut incoming = server::Connection::new(conn).await.unwrap();
        assert_matches!(
            incoming.accept().await.map(|_| ()).unwrap_err(),
            ConnectionError::Local {
                error: LocalError::Application {
                    code: Code::H3_STREAM_CREATION_ERROR,
                    ..
                }
            }
        );
    };

    tokio::select! { _ = server_fut => (), _ = client_fut => panic!("client resolved first") };
}

#[tokio::test]
async fn server_rejects_invalid_qpack_decoder_stream_instruction() {
    init_tracing();
    let mut pair = Pair::default();
    let mut server = pair.server();
    let (done_send, done_recv) = oneshot::channel();

    let client_fut = async {
        let connection = pair.client_inner().await;

        let mut control_stream = connection.open_uni().await.unwrap();
        let mut control = BytesMut::new();
        StreamType::CONTROL.encode(&mut control);
        Frame::<Bytes>::Settings(Settings::default()).encode(&mut control);
        control_stream.write_all(&control).await.unwrap();

        let mut decoder_stream = connection.open_uni().await.unwrap();
        let mut instruction = BytesMut::new();
        StreamType::DECODER.encode(&mut instruction);
        // No dynamic field section is outstanding on stream 0, so this Section
        // Acknowledgment is a decoder-stream error.
        // https://www.rfc-editor.org/rfc/rfc9204.html#section-4.4.1
        instruction.extend_from_slice(&[0x80]);
        decoder_stream.write_all(&instruction).await.unwrap();

        let _ = done_recv.await;
        drop(decoder_stream);
        drop(control_stream);
        drop(connection);
    };

    let server_fut = async {
        let conn = server.next().await;
        let mut incoming = server::Connection::new(conn).await.unwrap();
        assert_matches!(
            incoming.accept().await.map(|_| ()).unwrap_err(),
            ConnectionError::Local {
                error: LocalError::Application {
                    code: Code::QPACK_DECODER_STREAM_ERROR,
                    ..
                }
            }
        );
        done_send.send(()).unwrap();
    };

    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(client_fut, server_fut);
    })
    .await
    .expect("QPACK decoder-stream error was not observed");
}

#[tokio::test]
async fn server_rejects_invalid_qpack_encoder_stream_instruction() {
    init_tracing();
    let mut pair = Pair::default();
    let mut server = pair.server();
    let (done_send, done_recv) = oneshot::channel();

    let client_fut = async {
        let connection = pair.client_inner().await;

        let mut control_stream = connection.open_uni().await.unwrap();
        let mut control = BytesMut::new();
        StreamType::CONTROL.encode(&mut control);
        Frame::<Bytes>::Settings(Settings::default()).encode(&mut control);
        control_stream.write_all(&control).await.unwrap();

        let mut encoder_stream = connection.open_uni().await.unwrap();
        let mut instruction = BytesMut::new();
        StreamType::ENCODER.encode(&mut instruction);
        // The default server setting permits no dynamic table capacity. A Set
        // Dynamic Table Capacity instruction for 1 therefore exceeds the limit.
        // https://www.rfc-editor.org/rfc/rfc9204.html#section-4.3.1
        instruction.extend_from_slice(&[0x21]);
        encoder_stream.write_all(&instruction).await.unwrap();

        let _ = done_recv.await;
        drop(encoder_stream);
        drop(control_stream);
        drop(connection);
    };

    let server_fut = async {
        let conn = server.next().await;
        let mut incoming = server::Connection::new(conn).await.unwrap();
        assert_matches!(
            incoming.accept().await.map(|_| ()).unwrap_err(),
            ConnectionError::Local {
                error: LocalError::Application {
                    code: Code::QPACK_ENCODER_STREAM_ERROR,
                    ..
                }
            }
        );
        done_send.send(()).unwrap();
    };

    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(client_fut, server_fut);
    })
    .await
    .expect("QPACK encoder-stream error was not observed");
}

#[tokio::test]
async fn server_rejects_oversized_qpack_encoder_stream_string() {
    init_tracing();
    let mut pair = Pair::default();
    let mut server = pair.server();
    let (done_send, done_recv) = oneshot::channel();

    let client_fut = async {
        let connection = pair.client_inner().await;

        let mut control_stream = connection.open_uni().await.unwrap();
        let mut control = BytesMut::new();
        StreamType::CONTROL.encode(&mut control);
        Frame::<Bytes>::Settings(Settings::default()).encode(&mut control);
        control_stream.write_all(&control).await.unwrap();

        let mut encoder_stream = connection.open_uni().await.unwrap();
        let mut instruction = BytesMut::new();
        StreamType::ENCODER.encode(&mut instruction);
        // Insert with Literal Name, followed by an encoded name length of two.
        // The server's one-byte local decode budget rejects the instruction
        // before waiting for either payload byte.
        // https://www.rfc-editor.org/rfc/rfc9204.html#section-7.4
        instruction.extend_from_slice(&[0b0100_0010]);
        encoder_stream.write_all(&instruction).await.unwrap();

        let _ = done_recv.await;
        drop(encoder_stream);
        drop(control_stream);
        drop(connection);
    };

    let server_fut = async {
        let conn = server.next().await;
        let mut builder = server::builder();
        builder.max_qpack_decode_buffer_size(1);
        let mut incoming = builder.build(conn).await.unwrap();
        assert_matches!(
            incoming.accept().await.map(|_| ()).unwrap_err(),
            ConnectionError::Local {
                error: LocalError::Application {
                    code: Code::QPACK_ENCODER_STREAM_ERROR,
                    ..
                }
            }
        );
        done_send.send(()).unwrap();
    };

    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(client_fut, server_fut);
    })
    .await
    .expect("QPACK encoder-stream string limit was not enforced");
}

#[tokio::test]
async fn server_rejects_closed_qpack_encoder_stream() {
    init_tracing();
    let mut pair = Pair::default();
    let mut server = pair.server();
    let (done_send, done_recv) = oneshot::channel();

    let client_fut = async {
        let connection = pair.client_inner().await;

        let mut control_stream = connection.open_uni().await.unwrap();
        let mut control = BytesMut::new();
        StreamType::CONTROL.encode(&mut control);
        Frame::<Bytes>::Settings(Settings::default()).encode(&mut control);
        control_stream.write_all(&control).await.unwrap();

        let mut encoder_stream = connection.open_uni().await.unwrap();
        let mut stream_type = BytesMut::new();
        StreamType::ENCODER.encode(&mut stream_type);
        encoder_stream.write_all(&stream_type).await.unwrap();

        // FIN closes a critical QPACK stream even when no dynamic entries were sent.
        // https://www.rfc-editor.org/rfc/rfc9204.html#section-4.2
        encoder_stream.finish().unwrap();

        let _ = done_recv.await;
        drop(encoder_stream);
        drop(control_stream);
        drop(connection);
    };

    let server_fut = async {
        let conn = server.next().await;
        let mut incoming = server::Connection::new(conn).await.unwrap();
        assert_matches!(
            incoming.accept().await.map(|_| ()).unwrap_err(),
            ConnectionError::Local {
                error: LocalError::Application {
                    code: Code::H3_CLOSED_CRITICAL_STREAM,
                    ..
                }
            }
        );
        done_send.send(()).unwrap();
    };

    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(client_fut, server_fut);
    })
    .await
    .expect("closed QPACK encoder stream was not observed");
}

#[tokio::test]
async fn client_rejects_closed_qpack_decoder_stream() {
    init_tracing();
    let mut pair = Pair::default();
    let server = pair.server();
    let (done_send, done_recv) = oneshot::channel();

    let client_fut = async {
        let (mut connection, _send_request) =
            client::new(pair.client().await).await.expect("client init");

        assert_matches!(
            future::poll_fn(|cx| connection.poll_close(cx)).await,
            ConnectionError::Local {
                error: LocalError::Application {
                    code: Code::H3_CLOSED_CRITICAL_STREAM,
                    ..
                }
            }
        );
        done_send.send(()).unwrap();
    };

    let server_fut = async {
        let connection = server.endpoint.accept().await.unwrap().await.unwrap();
        let mut decoder_stream = connection.open_uni().await.unwrap();
        let mut stream_type = BytesMut::new();
        StreamType::DECODER.encode(&mut stream_type);
        decoder_stream.write_all(&stream_type).await.unwrap();

        // Both FIN and reset close a critical QPACK stream.
        // https://www.rfc-editor.org/rfc/rfc9204.html#section-4.2
        decoder_stream.finish().unwrap();

        let _ = done_recv.await;
        drop(decoder_stream);
        drop(connection);
    };

    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(client_fut, server_fut);
    })
    .await
    .expect("closed QPACK decoder stream was not observed");
}

#[tokio::test]
async fn client_rejects_invalid_qpack_feedback() {
    for instruction in [0x80, 0x00, 0x01] {
        let mut pair = Pair::default();
        let server = pair.server_inner();
        let client = async {
            let (mut driver, _send) = client::builder()
                .qpack_encoder_table_capacity(256)
                .qpack_encoder_allow_blocking(true)
                .build::<_, _, Bytes>(pair.client().await)
                .await
                .unwrap();
            assert_matches!(
                driver.wait_idle().await,
                ConnectionError::Local {
                    error: LocalError::Application {
                        code: Code::QPACK_DECODER_STREAM_ERROR,
                        ..
                    }
                }
            );
        };
        let peer = async {
            let connection = server.accept().await.unwrap().await.unwrap();
            let mut decoder = connection.open_uni().await.unwrap();
            // No outstanding sections or insertions. An ACK, a zero increment
            // and an increment beyond the table must all close the connection.
            // https://www.rfc-editor.org/rfc/rfc9204.html#section-4.4
            decoder.write_all(&[0x03, instruction]).await.unwrap();
            assert_matches!(
                connection.closed().await,
                quinn::ConnectionError::ApplicationClosed(close)
                    if close.error_code.into_inner() == Code::QPACK_DECODER_STREAM_ERROR.value()
            );
        };
        tokio::time::timeout(Duration::from_secs(5), future::join(client, peer))
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn client_flushes_insert_count_increment_without_a_blocked_request() {
    init_tracing();
    let mut pair = Pair::default();
    let server = pair.server();

    let client_fut = async {
        let mut builder = client::builder();
        builder.qpack_max_table_capacity(128);
        builder.send_grease(false);
        let (mut connection, _send_request) = builder
            .build::<_, _, Bytes>(pair.client().await)
            .await
            .expect("client init");

        assert_matches!(
            future::poll_fn(|cx| connection.poll_close(cx)).await,
            ConnectionError::Remote(ConnectionErrorIncoming::ApplicationClose {
                error_code,
            }) if error_code == Code::H3_NO_ERROR.value()
        );
    };

    let server_fut = async {
        let connection = server.endpoint.accept().await.unwrap().await.unwrap();

        let mut control_stream = connection.open_uni().await.unwrap();
        let mut control = BytesMut::new();
        StreamType::CONTROL.encode(&mut control);
        Frame::<Bytes>::Settings(Settings::default()).encode(&mut control);
        control_stream.write_all(&control).await.unwrap();

        let mut decoder_stream = connection.open_uni().await.unwrap();
        let mut stream_type = BytesMut::new();
        StreamType::DECODER.encode(&mut stream_type);
        decoder_stream.write_all(&stream_type).await.unwrap();

        let mut encoder_stream = connection.open_uni().await.unwrap();
        let mut instructions = BytesMut::new();
        StreamType::ENCODER.encode(&mut instructions);
        qpack::DynamicTableSizeUpdate(128).encode(&mut instructions);
        qpack::InsertWithoutNameRef::new("name", "value")
            .encode(&mut instructions)
            .unwrap();
        encoder_stream.write_all(&instructions).await.unwrap();

        let mut other_streams = Vec::new();
        loop {
            let mut stream = connection.accept_uni().await.unwrap();
            let mut received = BytesMut::new();
            while received.is_empty() {
                let chunk = stream
                    .read_chunk(usize::MAX, true)
                    .await
                    .unwrap()
                    .expect("client critical stream closed");
                received.extend_from_slice(&chunk.bytes);
            }

            let stream_type = StreamType::decode(&mut received).unwrap();
            if stream_type != StreamType::DECODER {
                other_streams.push(stream);
                continue;
            }

            while received.is_empty() {
                let chunk = stream
                    .read_chunk(usize::MAX, true)
                    .await
                    .unwrap()
                    .expect("client decoder stream closed");
                received.extend_from_slice(&chunk.bytes);
            }

            assert_eq!(
                qpack::InsertCountIncrement::decode(&mut received),
                Ok(Some(qpack::InsertCountIncrement(1)))
            );
            assert!(!received.has_remaining());
            other_streams.push(stream);
            break;
        }

        connection.close(
            quinn::VarInt::from_u64(Code::H3_NO_ERROR.value()).unwrap(),
            b"test complete",
        );

        drop((
            control_stream,
            decoder_stream,
            encoder_stream,
            other_streams,
        ));
    };

    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(client_fut, server_fut);
    })
    .await
    .expect("Insert Count Increment was not received");
}

/// Raw server-side QPACK streams after the client acknowledged `foo: bar`.
struct DynamicTablePeer {
    client_decoder: quinn::RecvStream,
    // Closing a critical stream is a connection error.
    _critical_streams: (Vec<quinn::SendStream>, Vec<quinn::RecvStream>),
}

impl DynamicTablePeer {
    // `:status: 200` and `foo: bar`: Required Insert Count 1 (encoded as 2 for
    // 4 entries), Base 1, static index 25 and dynamic entry 0.
    // https://www.rfc-editor.org/rfc/rfc9204.html#section-4.5.1
    const RESPONSE: [u8; 6] = [0x01, 0x04, 0x02, 0x00, 0xd9, 0x80];

    /// Inserts the entry into a 128-byte table and waits for the client's
    /// Insert Count Increment, so responses using it never block.
    async fn new(connection: &quinn::Connection) -> Self {
        let mut control_stream = connection.open_uni().await.unwrap();
        let mut control = BytesMut::new();
        StreamType::CONTROL.encode(&mut control);
        Frame::<Bytes>::Settings(Settings::default()).encode(&mut control);
        control_stream.write_all(&control).await.unwrap();

        let mut decoder_stream = connection.open_uni().await.unwrap();
        let mut stream_type = BytesMut::new();
        StreamType::DECODER.encode(&mut stream_type);
        decoder_stream.write_all(&stream_type).await.unwrap();

        let mut encoder_stream = connection.open_uni().await.unwrap();
        let mut instructions = BytesMut::new();
        StreamType::ENCODER.encode(&mut instructions);
        qpack::DynamicTableSizeUpdate(128).encode(&mut instructions);
        qpack::InsertWithoutNameRef::new("foo", "bar")
            .encode(&mut instructions)
            .unwrap();
        encoder_stream.write_all(&instructions).await.unwrap();

        let mut other_streams = Vec::new();
        let (mut client_decoder, mut received) = loop {
            let mut stream = connection.accept_uni().await.unwrap();
            let mut received = BytesMut::new();
            while received.is_empty() {
                let chunk = stream.read_chunk(usize::MAX, true).await.unwrap().unwrap();
                received.extend_from_slice(&chunk.bytes);
            }
            if StreamType::decode(&mut received).unwrap() == StreamType::DECODER {
                break (stream, received);
            }
            other_streams.push(stream);
        };
        while received.is_empty() {
            let chunk = client_decoder
                .read_chunk(usize::MAX, true)
                .await
                .unwrap()
                .unwrap();
            received.extend_from_slice(&chunk.bytes);
        }
        assert_eq!(
            qpack::InsertCountIncrement::decode(&mut received),
            Ok(Some(qpack::InsertCountIncrement(1)))
        );
        assert!(received.is_empty());

        Self {
            client_decoder,
            _critical_streams: (
                vec![control_stream, decoder_stream, encoder_stream],
                other_streams,
            ),
        }
    }
}

#[tokio::test]
async fn unread_uploads_do_not_stop_response_decoding() {
    const REQUESTS: usize = 300;
    const BODY_LEN: usize = 512;

    init_tracing();
    let mut pair = Pair::default();
    // Request heads fit the server's connection window; the bodies do not.
    std::sync::Arc::get_mut(&mut pair.config)
        .unwrap()
        .receive_window(quinn::VarInt::from_u32(48 * 1024))
        .max_concurrent_bidi_streams(quinn::VarInt::from_u32(REQUESTS as u32));
    let server = pair.server();
    let (ready_send, ready_recv) = oneshot::channel();

    let client_fut = async {
        let mut builder = client::builder();
        builder.qpack_max_table_capacity(128);
        builder.send_grease(false);
        let (mut connection, send_request) = builder
            .build::<_, _, Bytes>(pair.client().await)
            .await
            .expect("client init");

        // The uploads exhaust connection-level send credit, which the decoder
        // stream shares; decoding must not wait for its Section Acknowledgments
        // to be sent.
        let requests = async {
            ready_recv.await.unwrap();
            let streams = future::join_all((0..REQUESTS).map(|_| {
                let mut send_request = send_request.clone();
                async move {
                    let request = Request::post("https://localhost/").body(()).unwrap();
                    send_request.send_request(request).await.unwrap()
                }
            }))
            .await;
            let (sends, recvs): (Vec<_>, Vec<_>) =
                streams.into_iter().map(|stream| stream.split()).unzip();
            let uploads = future::join_all(sends.into_iter().map(|mut send| async move {
                let _ = send.send_data(Bytes::from(vec![0; BODY_LEN])).await;
                std::future::pending::<()>().await;
            }));
            let responses = future::join_all(recvs.into_iter().map(|mut recv| async move {
                let response = recv.recv_response().await.unwrap();
                assert_eq!(response.headers()["foo"], "bar");
                // Keep reading open, so no Stream Cancellation is queued.
                recv
            }));
            future::select(std::pin::pin!(responses), std::pin::pin!(uploads)).await;
        };
        let drive = future::poll_fn(|cx| connection.poll_close(cx));
        if let future::Either::Right((error, _)) =
            future::select(std::pin::pin!(requests), std::pin::pin!(drive)).await
        {
            panic!("connection closed early: {error:?}");
        }
    };

    let server_fut = async {
        let connection = server.endpoint.accept().await.unwrap().await.unwrap();
        let mut peer = DynamicTablePeer::new(&connection).await;
        ready_send.send(()).unwrap();

        // The peer reads its decoder stream but none of the request bodies.
        let read_decoder = async {
            while let Some(_chunk) = peer
                .client_decoder
                .read_chunk(usize::MAX, true)
                .await
                .unwrap()
            {}
        };
        let respond = async {
            let mut streams = Vec::new();
            for _ in 0..REQUESTS {
                let (mut send, recv) = connection.accept_bi().await.unwrap();
                send.write_all(&DynamicTablePeer::RESPONSE).await.unwrap();
                send.finish().unwrap();
                streams.push((send, recv));
            }
            std::future::pending::<()>().await;
        };
        future::join(read_decoder, respond).await;
    };

    tokio::time::timeout(Duration::from_secs(10), async {
        tokio::select! {
            () = client_fut => {}
            _ = server_fut => unreachable!("the server keeps its streams open"),
        }
    })
    .await
    .expect("response decoding waited for connection-level send credit");
}

#[tokio::test]
async fn abandoned_requests_release_their_stream_cancellations() {
    const REQUESTS: usize = 2 * qpack::MAX_QUEUED_DECODER_INSTRUCTIONS;

    init_tracing();
    let mut pair = Pair::default();
    std::sync::Arc::get_mut(&mut pair.config)
        .unwrap()
        .max_concurrent_bidi_streams(quinn::VarInt::from_u32(REQUESTS as u32 + 1));
    let server = pair.server();
    let (ready_send, ready_recv) = oneshot::channel();

    let client_fut = async {
        let mut builder = client::builder();
        builder.qpack_max_table_capacity(128);
        builder.send_grease(false);
        let (mut connection, mut send_request) = builder
            .build::<_, _, Bytes>(pair.client().await)
            .await
            .expect("client init");
        // Clients pause dynamic decoding at the bound; servers never do.
        assert!(
            connection
                .inner
                .dynamic_qpack_decoder()
                .unwrap()
                .instruction_bound()
        );

        // Each dropped request queues a Stream Cancellation; once the driver
        // writes them, the next dynamic response still decodes.
        // https://www.rfc-editor.org/rfc/rfc9204.html#section-4.4.2
        let requests = async {
            ready_recv.await.unwrap();
            for _ in 0..REQUESTS {
                let request = Request::get("https://localhost/").body(()).unwrap();
                let mut stream = send_request.send_request(request).await.unwrap();
                stream.finish().await.unwrap();
            }
            let request = Request::get("https://localhost/").body(()).unwrap();
            let mut stream = send_request.send_request(request).await.unwrap();
            stream.finish().await.unwrap();
            let response = stream.recv_response().await.unwrap();
            assert_eq!(response.headers()["foo"], "bar");
        };
        let drive = future::poll_fn(|cx| connection.poll_close(cx));
        if let future::Either::Right((error, _)) =
            future::select(std::pin::pin!(requests), std::pin::pin!(drive)).await
        {
            panic!("connection closed early: {error:?}");
        }
    };

    let server_fut = async {
        let connection = server.endpoint.accept().await.unwrap().await.unwrap();
        let peer = DynamicTablePeer::new(&connection).await;
        ready_send.send(()).unwrap();
        let mut streams = Vec::new();
        for _ in 0..REQUESTS {
            streams.push(connection.accept_bi().await.unwrap());
        }
        let (mut send, recv) = connection.accept_bi().await.unwrap();
        send.write_all(&DynamicTablePeer::RESPONSE).await.unwrap();
        send.finish().unwrap();
        (connection, peer, streams, send, recv)
    };

    tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(client_fut, server_fut);
    })
    .await
    .expect("Stream Cancellations kept decoding paused");
}

#[tokio::test]
async fn idle_server_driver_does_not_pause_request_decoding() {
    // `GET https://localhost/` plus `foo: bar` as dynamic entry 0: Required
    // Insert Count 1 (encoded as 2), Base 1, static :method, :scheme and :path,
    // a literal :authority, then the dynamic entry.
    // https://www.rfc-editor.org/rfc/rfc9204.html#section-4.5
    const REQUEST: &[u8] = b"\x01\x11\x02\x00\xd1\xd7\xc1\x50\x09localhost\x80";
    const REQUESTS: usize = qpack::MAX_QUEUED_DECODER_INSTRUCTIONS + 1;

    init_tracing();
    let mut pair = Pair::default();
    std::sync::Arc::get_mut(&mut pair.config)
        .unwrap()
        .max_concurrent_bidi_streams(quinn::VarInt::from_u32(REQUESTS as u32));
    let mut server = pair.server();
    let (resolved_send, resolved_recv) = oneshot::channel();

    let client_fut = async {
        let connection = pair.client_inner().await;
        let peer = DynamicTablePeer::new(&connection).await;
        let mut streams = Vec::new();
        for _ in 0..REQUESTS {
            let (mut send, recv) = connection.open_bi().await.unwrap();
            send.write_all(REQUEST).await.unwrap();
            send.finish().unwrap();
            streams.push((send, recv));
        }
        resolved_recv.await.unwrap();
        (connection, peer, streams)
    };

    let server_fut = async {
        let mut incoming = server::builder()
            .qpack_max_table_capacity(128)
            .build(server.next().await)
            .await
            .unwrap();
        let mut resolvers = Vec::new();
        for _ in 0..REQUESTS {
            resolvers.push(incoming.accept().await.unwrap().unwrap());
        }
        // An application may stop polling accept(), the server driver, while it
        // handles requests; their Section Acknowledgments must not stall it.
        let mut streams = Vec::new();
        for resolver in resolvers {
            let (request, stream) = resolver.resolve_request().await.unwrap();
            assert_eq!(request.headers()["foo"], "bar");
            streams.push(stream);
        }
        resolved_send.send(()).unwrap();
        (incoming, streams)
    };

    tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(client_fut, server_fut);
    })
    .await
    .expect("request decoding waited for the server driver");
}

#[tokio::test]
async fn control_close_send_error() {
    init_tracing();
    let mut pair = Pair::default();
    let mut server = pair.server();

    let client_fut = async {
        let connection = pair.client_inner().await;
        let mut control_stream = connection.open_uni().await.unwrap();

        let mut buf = BytesMut::new();
        StreamType::CONTROL.encode(&mut buf);
        control_stream.write_all(&buf[..]).await.unwrap();

        //= https://www.rfc-editor.org/rfc/rfc9114#section-6.2.1
        //= type=test
        //# If either control
        //# stream is closed at any point, this MUST be treated as a connection
        //# error of type H3_CLOSED_CRITICAL_STREAM.
        control_stream.finish().unwrap(); // close the client control stream immediately

        // create the Connection manually, so it does not open a second Control stream

        let connection_error = loop {
            let accepted = connection.accept_bi().await;
            match accepted {
                // do nothing with the stream
                Ok(_) => continue,
                Err(err) => break err,
            }
        };

        let err_code = match connection_error {
            quinn::ConnectionError::ApplicationClosed(quinn::ApplicationClose {
                error_code,
                ..
            }) => error_code.into_inner(),
            e => panic!("unexpected error: {:?}", e),
        };
        assert_eq!(err_code, Code::H3_CLOSED_CRITICAL_STREAM.value());
    };

    let server_fut = async {
        let conn = server.next().await;
        let mut incoming = server::Connection::new(conn).await.unwrap();
        // Driver detects that the receiving side of the control stream has been closed
        assert_matches!(
            incoming.accept().await.map(|_| ()).unwrap_err(),
            ConnectionError::Local {
                error: LocalError::Application {
                    code: Code::H3_CLOSED_CRITICAL_STREAM,
                    reason: reason_string
                }
            }
            if reason_string.starts_with("control stream was closed"));
        // Poll it once again returns the previously stored error
        assert_matches!(
            incoming.accept().await.map(|_| ()).unwrap_err(),
            ConnectionError::Local {
                error: LocalError::Application {
                    code: Code::H3_CLOSED_CRITICAL_STREAM,
                    reason: reason_string
                }
            }
            if reason_string.starts_with("control stream was closed"));
    };

    tokio::join!(server_fut, client_fut);
}

#[tokio::test]
async fn missing_settings() {
    init_tracing();
    let mut pair = Pair::default();
    let mut server = pair.server();

    let client_fut = async {
        let connection = pair.client_inner().await;
        let mut control_stream = connection.open_uni().await.unwrap();

        let mut buf = BytesMut::new();
        StreamType::CONTROL.encode(&mut buf);

        //= https://www.rfc-editor.org/rfc/rfc9114#section-6.2.1
        //= type=test
        //# If the first frame of the control stream is any other frame
        //# type, this MUST be treated as a connection error of type
        //# H3_MISSING_SETTINGS.
        Frame::<Bytes>::CancelPush(PushId(0)).encode(&mut buf);
        control_stream.write_all(&buf[..]).await.unwrap();

        tokio::time::sleep(Duration::from_secs(10)).await;
    };

    let server_fut = async {
        let conn = server.next().await;
        let mut incoming = server::Connection::new(conn).await.unwrap();
        assert_matches!(
            incoming.accept().await.map(|_| ()).unwrap_err(),
            ConnectionError::Local {
                error: LocalError::Application {
                    code: Code::H3_MISSING_SETTINGS,
                    ..
                }
            }
        );
    };

    tokio::select! { _ = server_fut => (), _ = client_fut => panic!("client resolved first") };
}

#[tokio::test]
async fn unknown_frame_before_settings_is_missing_settings() {
    init_tracing();
    let reserved = {
        let mut buf = BytesMut::new();
        FrameType::RESERVED.encode(&mut buf);
        VarInt(0).encode(&mut buf);
        buf
    };
    let settings = {
        let mut buf = BytesMut::new();
        Frame::<Bytes>::Settings(Settings::default()).encode(&mut buf);
        buf
    };
    let goaway = {
        let mut buf = BytesMut::new();
        Frame::<Bytes>::Goaway(VarInt(0)).encode(&mut buf);
        buf
    };
    let control = |frames: &[&BytesMut]| {
        let mut buf = BytesMut::new();
        StreamType::CONTROL.encode(&mut buf);
        frames.iter().for_each(|frame| buf.extend_from_slice(frame));
        buf
    };
    let missing_settings = |error: ConnectionError| {
        assert_matches!(
            error,
            ConnectionError::Local {
                error: LocalError::Application {
                    code: Code::H3_MISSING_SETTINGS,
                    ..
                }
            }
        );
    };

    //= https://www.rfc-editor.org/rfc/rfc9114#section-9
    //= type=test
    //# However, where a known frame type is required to be in
    //# a specific location, such as the SETTINGS frame as the first frame of
    //# the control stream (see Section 6.2.1), an unknown frame type does
    //# not satisfy that requirement and SHOULD be treated as an error.

    // Server role. An unknown frame cannot stand in for SETTINGS, whether
    // SETTINGS follows it or nothing does. After SETTINGS it is ignored: the
    // GOAWAY behind it on the same stream ends accept() only once it was read.
    for (frames, rejected) in [
        (vec![&reserved, &settings], true),
        (vec![&reserved], true),
        (vec![&settings, &reserved, &goaway], false),
    ] {
        let control = control(&frames);
        let mut pair = Pair::default();
        let mut server = pair.server();
        let client_fut = async {
            let connection = pair.client_inner().await;
            let mut control_stream = connection.open_uni().await.unwrap();
            control_stream.write_all(&control).await.unwrap();
            connection.closed().await;
        };
        let server_fut = async {
            let mut incoming = server::Connection::new(server.next().await).await.unwrap();
            let accepted = incoming.accept().await.map(|request| request.is_some());
            if rejected {
                missing_settings(accepted.unwrap_err());
            } else {
                assert_matches!(accepted, Ok(false));
            }
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::select! { biased; () = server_fut => (), () = client_fut => panic!("client closed first") }
        })
        .await
        .unwrap_or_else(|_| panic!("server did not handle {control:x?}"));
    }

    // Client role, through the connection driver.
    let control = control(&[&reserved]);
    let mut pair = Pair::default();
    let server = pair.server_inner();
    let client_fut = async {
        let (mut driver, _send) = client::new(pair.client().await).await.unwrap();
        missing_settings(future::poll_fn(|cx| driver.poll_close(cx)).await);
    };
    let server_fut = async {
        let conn = server.accept().await.unwrap().await.unwrap();
        let mut control_stream = conn.open_uni().await.unwrap();
        control_stream.write_all(&control).await.unwrap();
        conn.closed().await;
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(client_fut, server_fut);
    })
    .await
    .expect("client did not reject an unknown first frame");
}

#[tokio::test]
async fn control_stream_frame_unexpected() {
    init_tracing();
    let mut pair = Pair::default();
    let mut server = pair.server();

    let client_fut = async {
        let connection = pair.client_inner().await;
        let mut control_stream = connection.open_uni().await.unwrap();

        // Send a Settings frame or we get a H3_MISSING_SETTINGS instead of H3_FRAME_UNEXPECTED
        let mut buf = BytesMut::new();
        StreamType::CONTROL.encode(&mut buf);
        Frame::Settings::<Bytes>(Settings::default()).encode(&mut buf);
        control_stream.write_all(&buf[..]).await.unwrap();

        //= https://www.rfc-editor.org/rfc/rfc9114#section-7.2.1
        //= type=test
        //# If
        //# a DATA frame is received on a control stream, the recipient MUST
        //# respond with a connection error of type H3_FRAME_UNEXPECTED.
        let mut buf = BytesMut::new();
        Frame::Data(Bytes::from("")).encode(&mut buf);
        control_stream.write_all(&buf[..]).await.unwrap();
        tokio::time::sleep(Duration::from_secs(10)).await;
    };

    let server_fut = async {
        let conn = server.next().await;
        let mut incoming = server::Connection::new(conn).await.unwrap();
        assert_matches!(
            incoming.accept().await.map(|_| ()).unwrap_err(),
            ConnectionError::Local {
                error: LocalError::Application {
                    code: Code::H3_FRAME_UNEXPECTED,
                    ..
                }
            }
        );
    };

    tokio::select! { _ = server_fut => (), _ = client_fut => panic!("client resolved first") };
}

#[tokio::test]
async fn timeout_on_control_frame_read() {
    init_tracing();
    let mut pair = Pair::default();
    pair.with_timeout(Duration::from_millis(10));

    let mut server = pair.server();

    let client_fut = async {
        let (mut driver, _send_request) = client::new(pair.client().await).await.unwrap();
        let _ = future::poll_fn(|cx| driver.poll_close(cx)).await;
    };

    let server_fut = async {
        let conn = server.next().await;
        let mut incoming = server::Connection::new(conn).await.unwrap();
        assert_matches!(
            incoming.accept().await.map(|_| ()).unwrap_err(),
            ConnectionError::Timeout
        );
    };

    tokio::join!(server_fut, client_fut);
}

/// Raw control frames, each preceded by whatever the control stream needs to
/// reach it.
fn malformed_control_streams(frames: &[&[u8]]) -> Vec<BytesMut> {
    frames
        .iter()
        .map(|frame| {
            let mut buf = BytesMut::new();
            StreamType::CONTROL.encode(&mut buf);
            // A truncated SETTINGS frame is itself the first frame.
            if frame[0] != 0x04 {
                Frame::<Bytes>::Settings(Settings::default()).encode(&mut buf);
            }
            buf.extend_from_slice(frame);
            buf
        })
        .collect()
}

#[tokio::test]
async fn control_frame_payload_must_hold_exactly_its_fields() {
    init_tracing();
    // https://www.rfc-editor.org/rfc/rfc9114.html#section-7.1
    // Client role: the server's control stream carries the malformed frame.
    for control in malformed_control_streams(&[
        &[0x07, 0x00],             // GOAWAY without an identifier
        &[0x07, 0x02, 0x04, 0x00], // GOAWAY with a trailing byte
        &[0x04, 0x01, 0x01],       // SETTINGS with a lone identifier
    ]) {
        client_rejects_control_stream(&control, Code::H3_FRAME_ERROR).await;
    }

    // Server role: the client's control stream carries the malformed frame.
    for control in malformed_control_streams(&[
        &[0x0d, 0x00], // MAX_PUSH_ID without a push ID
        // A valid PRIORITY_UPDATE, then one without a target ID
        &[
            0x80, 0x0f, 0x07, 0x00, 0x01, 0x00, 0x80, 0x0f, 0x07, 0x00, 0x00,
        ],
    ]) {
        server_rejects_control_stream(&control, Code::H3_FRAME_ERROR).await;
    }
}

#[tokio::test]
async fn boolean_settings_must_be_zero_or_one() {
    init_tracing();
    // https://www.rfc-editor.org/rfc/rfc9297.html#section-2.1.1
    // https://www.rfc-editor.org/rfc/rfc9220.html#section-3
    for control in malformed_control_streams(&[
        &[0x04, 0x02, 0x33, 0x02], // SETTINGS_H3_DATAGRAM = 2
        &[0x04, 0x02, 0x08, 0x02], // SETTINGS_ENABLE_CONNECT_PROTOCOL = 2
    ]) {
        client_rejects_control_stream(&control, Code::H3_SETTINGS_ERROR).await;
    }
}

#[tokio::test]
async fn priority_update_flows_only_from_client_to_server() {
    init_tracing();
    // https://www.rfc-editor.org/rfc/rfc9218.html#section-7.2
    let request_update: &[u8] = &[0x80, 0x0f, 0x07, 0x00, 0x01, 0x00];
    client_rejects_control_stream(
        &malformed_control_streams(&[request_update])[0],
        Code::H3_FRAME_UNEXPECTED,
    )
    .await;
    for control in malformed_control_streams(&[
        &[0x80, 0x0f, 0x07, 0x00, 0x01, 0x01], // a server-initiated bidirectional stream
        &[0x80, 0x0f, 0x07, 0x00, 0x01, 0x02], // a client-initiated unidirectional stream
        &[0x80, 0x0f, 0x07, 0x01, 0x01, 0x00], // a push this server never promised
    ]) {
        server_rejects_control_stream(&control, Code::H3_ID_ERROR).await;
    }
}

#[tokio::test]
async fn client_rejects_server_priority_update_at_the_frame_header() {
    init_tracing();
    for ty in [
        FrameType::PRIORITY_UPDATE_REQUEST,
        FrameType::PRIORITY_UPDATE_PUSH,
    ] {
        for len in [0_u32, 1, 65537] {
            let mut header = Vec::new();
            ty.encode(&mut header);
            VarInt::from_u32(len).encode(&mut header);
            let mut control = vec![0x00];
            control.extend_from_slice(&header);
            client_rejects_control_stream(&control, Code::H3_MISSING_SETTINGS).await;

            let control = &malformed_control_streams(&[&header])[0];
            client_rejects_control_stream(control, Code::H3_FRAME_UNEXPECTED).await;
        }
    }
}

#[tokio::test]
async fn server_rejects_priority_update_before_settings_at_the_frame_header() {
    init_tracing();
    for ty in [
        FrameType::PRIORITY_UPDATE_REQUEST,
        FrameType::PRIORITY_UPDATE_PUSH,
    ] {
        for len in [1_u32, 0, 65_537] {
            let mut control = Vec::new();
            StreamType::CONTROL.encode(&mut control);
            ty.encode(&mut control);
            VarInt::from_u32(len).encode(&mut control);
            server_rejects_control_stream(&control, Code::H3_MISSING_SETTINGS).await;
        }
    }
}

#[tokio::test]
async fn priority_update_uses_writable_control_stream_without_polling_the_driver() {
    init_tracing();
    let mut pair = Pair::default();
    let server = pair.server_inner();
    let (done_tx, done_rx) = oneshot::channel();

    let client_fut = async {
        let (_driver, sender) = client::builder()
            .send_priority_update(true)
            .build::<_, _, Bytes>(pair.client().await)
            .await
            .unwrap();
        let mut sender = sender.clone();
        let from_header = Request::get("https://localhost/")
            .header("priority", "u=1")
            .body(())
            .unwrap();
        let _first = sender.send_request(from_header).await.unwrap();
        let request = Request::get("https://localhost/")
            .extension(crate::ext::PriorityUpdate::new(HeaderValue::from_static(
                "u=0, i",
            )))
            .body(())
            .unwrap();
        let _request = sender.send_request(request).await.unwrap();
        done_rx.await.unwrap();
    };
    let server_fut = async {
        let connection = server.accept().await.unwrap().await.unwrap();
        let mut expected_ids = [0, 4].into_iter();
        let mut got_settings = false;
        let (_, _streams) = read_peer_control_stream(&connection, |frame| match frame {
            Frame::Settings(_) => {
                got_settings = true;
                None
            }
            Frame::PriorityUpdateRequest(id) => {
                assert!(got_settings, "the update preceded SETTINGS");
                assert_eq!(Some(id.into_inner()), expected_ids.next());
                expected_ids.as_slice().is_empty().then_some(())
            }
            _ => None,
        })
        .await;
        done_tx.send(()).unwrap();
    };

    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(client_fut, server_fut);
    })
    .await
    .expect("writable control stream did not send the update");
}

#[tokio::test]
async fn priority_updates_queued_on_a_blocked_control_stream_reach_the_server() {
    init_tracing();
    const REQUESTS: u64 = 16;
    let mut pair = Pair::default();
    // The client control stream blocks after SETTINGS and a few updates until the
    // server reads it, so the driver has to write the queued ones.
    pair.with_stream_receive_window(128);
    let server = pair.server_inner();
    let (sent_tx, sent_rx) = oneshot::channel();

    let client_fut = async {
        let (mut driver, mut client) = client::builder()
            .send_priority_update(true)
            .build::<_, _, Bytes>(pair.client().await)
            .await
            .unwrap();
        let requests = async {
            let mut streams = Vec::new();
            for _ in 0..REQUESTS {
                let mut request = Request::get("https://localhost/").body(()).unwrap();
                request
                    .extensions_mut()
                    .insert(crate::ext::PriorityUpdate::new(HeaderValue::from_static(
                        "u=0, i",
                    )));
                streams.push(client.send_request(request).await.unwrap());
            }
            sent_tx.send(()).unwrap();
            future::pending::<()>().await
        };
        tokio::select! {
            () = requests => {}
            error = future::poll_fn(|cx| driver.poll_close(cx)) => {
                panic!("client closed: {error:?}")
            }
        }
    };
    let server_fut = async {
        let connection = server.accept().await.unwrap().await.unwrap();
        sent_rx.await.unwrap();
        let mut updates = 0;
        let _streams = read_peer_control_stream(&connection, |frame| {
            updates += u64::from(matches!(frame, Frame::PriorityUpdateRequest(_)));
            (updates == REQUESTS).then_some(())
        })
        .await;
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::select! {
            () = client_fut => {}
            () = server_fut => {}
        }
    })
    .await
    .expect("PRIORITY_UPDATE frames did not reach the server");
}

/// Opens `control` as the client's control stream and expects the server to
/// close the connection with `code`.
async fn server_rejects_control_stream(control: &[u8], code: Code) {
    let mut pair = Pair::default();
    let mut server = pair.server();
    let client_fut = async {
        let connection = pair.client_inner().await;
        let mut control_stream = connection.open_uni().await.unwrap();
        control_stream.write_all(control).await.unwrap();
        connection.closed().await;
    };
    let server_fut = async {
        let mut incoming = server::Connection::new(server.next().await).await.unwrap();
        assert_matches!(
            incoming.accept().await.map(|_| ()).unwrap_err(),
            ConnectionError::Local {
                error: LocalError::Application { code: actual, .. }
            } if actual == code
        );
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(client_fut, server_fut);
    })
    .await
    .unwrap_or_else(|_| panic!("server did not reject {control:x?}"));
}

#[tokio::test]
async fn control_frames_are_rejected_at_their_header() {
    init_tracing();
    // Only the frame header is sent and the stream stays open, so each frame
    // must be rejected before its payload would be buffered.
    // https://www.rfc-editor.org/rfc/rfc9114.html#section-10.5
    for (frame, code) in [
        // HEADERS of 2^30 - 1 bytes on the control stream.
        (
            &[0x01, 0xbf, 0xff, 0xff, 0xff][..],
            Code::H3_FRAME_UNEXPECTED,
        ),
        // HTTP/2 PING of 2^30 - 1 bytes.
        (&[0x06, 0xbf, 0xff, 0xff, 0xff], Code::H3_FRAME_UNEXPECTED),
        // GOAWAY of 2^30 bytes, as sent by h3spec.
        (
            &[0x07, 0xc0, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00],
            Code::H3_EXCESSIVE_LOAD,
        ),
        // SETTINGS of 64 KiB + 1 bytes.
        (&[0x04, 0x80, 0x01, 0x00, 0x01], Code::H3_EXCESSIVE_LOAD),
    ] {
        for control in malformed_control_streams(&[frame]) {
            client_rejects_control_stream(&control, code).await;
        }
    }
}

#[tokio::test]
async fn control_frames_on_request_streams_are_unexpected() {
    init_tracing();
    // Empty payloads would be frame errors; the type alone is unexpected here.
    // https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2.3
    // https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2.6
    let unexpected = |error: quinn::ConnectionError| {
        assert_matches!(
            error,
            quinn::ConnectionError::ApplicationClosed(close)
                if close.error_code.into_inner() == Code::H3_FRAME_UNEXPECTED.value()
        );
    };

    // Server role: CANCEL_PUSH opens a request stream.
    let mut pair = Pair::default();
    let mut server = pair.server();
    let client_fut = async {
        let connection = pair.client_inner().await;
        let (mut send, _recv) = connection.open_bi().await.unwrap();
        send.write_all(&[0x03, 0x00]).await.unwrap();
        unexpected(connection.closed().await);
    };
    let server_fut = async {
        let mut incoming = server::Connection::new(server.next().await).await.unwrap();
        let resolver = incoming.accept().await.unwrap().unwrap();
        assert_matches!(
            resolver.resolve_request().await.map(|_| ()),
            Err(StreamError::ConnectionError(ConnectionError::Local {
                error: LocalError::Application {
                    code: Code::H3_FRAME_UNEXPECTED,
                    ..
                }
            }))
        );
        // Keep driving until the connection error is sent.
        let _ = incoming.accept().await;
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(client_fut, server_fut);
    })
    .await
    .expect("server did not reject CANCEL_PUSH on a request stream");

    // Client role: GOAWAY on the response stream.
    let mut pair = Pair::default();
    let server = pair.server_inner();
    let client_fut = async {
        let (mut driver, mut send_request) = client::new(pair.client().await).await.unwrap();
        let request = async {
            let mut stream = send_request
                .send_request(Request::get("http://no.way").body(()).unwrap())
                .await
                .unwrap();
            assert!(stream.recv_response().await.is_err());
        };
        let (_, error) = tokio::join!(request, driver.wait_idle());
        assert_matches!(
            error,
            ConnectionError::Local {
                error: LocalError::Application {
                    code: Code::H3_FRAME_UNEXPECTED,
                    ..
                }
            }
        );
    };
    let server_fut = async {
        let conn = server.accept().await.unwrap().await.unwrap();
        let (mut send, _recv) = conn.accept_bi().await.unwrap();
        send.write_all(&[0x07, 0x00]).await.unwrap();
        unexpected(conn.closed().await);
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(client_fut, server_fut);
    })
    .await
    .expect("client did not reject GOAWAY on a response stream");
}

/// Opens `control` as the server's control stream and expects the client to
/// close the connection with `code`.
async fn client_rejects_control_stream(control: &[u8], code: Code) {
    let mut pair = Pair::default();
    let server = pair.server_inner();
    let client_fut = async {
        let (mut driver, _send) = client::new(pair.client().await).await.unwrap();
        assert_matches!(
            future::poll_fn(|cx| driver.poll_close(cx)).await,
            ConnectionError::Local {
                error: LocalError::Application { code: actual, .. }
            } if actual == code
        );
    };
    let server_fut = async {
        let conn = server.accept().await.unwrap().await.unwrap();
        let mut control_stream = conn.open_uni().await.unwrap();
        control_stream.write_all(control).await.unwrap();
        conn.closed().await;
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(client_fut, server_fut);
    })
    .await
    .unwrap_or_else(|_| panic!("client did not reject {control:x?}"));
}

#[tokio::test]
async fn blocked_grease_stream_does_not_hold_back_control_frames() {
    init_tracing();
    let mut pair = Pair::default();
    // Room for the client's three critical streams only, the minimum RFC 9114
    // requires, so its GREASE stream cannot open yet.
    // https://www.rfc-editor.org/rfc/rfc9114#section-6.2
    std::sync::Arc::get_mut(&mut pair.config)
        .unwrap()
        .max_concurrent_uni_streams(quinn::VarInt::from_u32(3));
    let server = pair.server_inner();
    let (goaway_tx, goaway_rx) = oneshot::channel();

    let client_fut = async {
        let (mut driver, send_request) = client::new(pair.client().await).await.unwrap();
        tokio::select! {
            biased;
            () = goaway_published(&send_request, 4) => goaway_tx.send(()).unwrap(),
            error = driver.wait_idle() => panic!("connection failed: {error}"),
        }
        // A larger GOAWAY is rejected only because the first one was read.
        assert_matches!(
            driver.wait_idle().await,
            ConnectionError::Local {
                error: LocalError::Application {
                    code: Code::H3_ID_ERROR,
                    ..
                }
            }
        );
    };
    let server_fut = async {
        let conn = server.accept().await.unwrap().await.unwrap();
        let mut control_stream = conn.open_uni().await.unwrap();
        let mut buf = BytesMut::new();
        StreamType::CONTROL.encode(&mut buf);
        Frame::<Bytes>::Settings(Settings::default()).encode(&mut buf);
        Frame::<Bytes>::Goaway(VarInt(4)).encode(&mut buf);
        control_stream.write_all(&buf).await.unwrap();

        // The GOAWAY took effect while the GREASE stream was blocked, and a
        // fourth stream still lets the GREASE stream out.
        goaway_rx.await.unwrap();
        // Hold the critical streams: closing one would return its credit. The
        // idle QPACK streams show up only once the GREASE stream opens them.
        // https://www.rfc-editor.org/rfc/rfc9000#section-3.2
        let mut critical_streams = vec![conn.accept_uni().await.unwrap()];
        conn.set_max_concurrent_uni_streams(quinn::VarInt::from_u32(4));
        for _ in 0..2 {
            critical_streams.push(conn.accept_uni().await.unwrap());
        }
        let mut grease = conn.accept_uni().await.unwrap();
        let grease = grease.read_to_end(64).await.unwrap();
        let stream_type = StreamType::decode(&mut &grease[..]).unwrap().value();
        assert_eq!(
            stream_type.checked_sub(0x21).map(|n| n % 0x1f),
            Some(0),
            "{stream_type:#x}"
        );

        let mut buf = BytesMut::new();
        Frame::<Bytes>::Goaway(VarInt(8)).encode(&mut buf);
        control_stream.write_all(&buf).await.unwrap();
        conn.closed().await;
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(client_fut, server_fut);
    })
    .await
    .expect("the client stalled behind its blocked GREASE stream");
}

/// Reads a client unidirectional stream type; a control stream must start with SETTINGS.
async fn client_stream_type(recv: &mut quinn::RecvStream) -> StreamType {
    let mut buf = BytesMut::new();
    loop {
        let chunk = recv.read_chunk(usize::MAX, true).await.unwrap().unwrap();
        buf.extend_from_slice(&chunk.bytes);
        let mut cursor = std::io::Cursor::new(&buf[..]);
        let Ok(stream_type) = StreamType::decode(&mut cursor) else {
            continue;
        };
        if stream_type != StreamType::CONTROL {
            return stream_type;
        }
        match Frame::decode(&mut cursor) {
            Ok(Frame::Settings(_)) => return stream_type,
            Err(frame::FrameError::Incomplete(_)) => {}
            other => panic!("control stream did not start with SETTINGS: {other:?}"),
        }
    }
}

#[tokio::test]
async fn client_build_does_not_wait_for_critical_stream_credit() {
    init_tracing();
    let request = || Request::get("http://localhost/").body(()).unwrap();

    // A compliant peer: the driver is never polled, so SETTINGS was written by
    // `build`, ahead of the first request's HEADERS. The QPACK streams stay
    // silent until they carry an instruction.
    let mut pair = Pair::default();
    let server = pair.server_inner();
    let (done_tx, done_rx) = oneshot::channel();
    let client_fut = async {
        let (_driver, mut send_request) = client::new(pair.client().await)
            .now_or_never()
            .expect("build waited for the peer")
            .unwrap();
        let mut stream = send_request.send_request(request()).await.unwrap();
        stream.finish().await.unwrap();
        done_rx.await.unwrap();
    };
    let server_fut = async {
        let conn = server.accept().await.unwrap().await.unwrap();
        let mut control = conn.accept_uni().await.unwrap();
        assert_eq!(client_stream_type(&mut control).await, StreamType::CONTROL);
        let (_send, mut recv) = conn.accept_bi().await.unwrap();
        let head = recv.read_to_end(1024).await.unwrap();
        assert_matches!(Frame::decode(&mut &head[..]), Ok(Frame::Headers(_)));
        done_tx.send(()).unwrap();
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(client_fut, server_fut);
    })
    .await
    .expect("SETTINGS was not sent by build");

    // A peer granting no unidirectional streams, below the three RFC 9114
    // Section 6.2 requires, delays only the critical streams: requests still
    // complete, SETTINGS needs just one stream, and setup finishes once credit
    // arrives. A shutdown cancelled meanwhile does not drop its GOAWAY.
    let mut pair = Pair::default();
    std::sync::Arc::get_mut(&mut pair.config)
        .unwrap()
        .max_concurrent_uni_streams(quinn::VarInt::from_u32(0));
    let server = pair.server_inner();
    let (credit_tx, credit_rx) = oneshot::channel();
    let (settings_tx, settings_rx) = oneshot::channel();
    let client_fut = async {
        let (mut driver, mut send_request) = client::new(pair.client().await)
            .now_or_never()
            .expect("build waited for unidirectional stream credit")
            .unwrap();
        let response = async {
            let mut stream = send_request.send_request(request()).await.unwrap();
            stream.finish().await.unwrap();
            stream.recv_response().await.unwrap()
        };
        tokio::select! {
            biased;
            response = response => assert_eq!(response.status(), StatusCode::OK),
            error = driver.wait_idle() => panic!("connection failed: {error}"),
        }
        for _ in 0..2 {
            let shutdown = tokio::time::timeout(Duration::from_millis(50), driver.shutdown(0));
            assert!(shutdown.await.is_err(), "GOAWAY was skipped");
        }
        credit_tx.send(()).unwrap();
        driver.shutdown(0).await.unwrap();
        settings_rx.await.unwrap();
    };
    let server_fut = async {
        let conn = server.accept().await.unwrap().await.unwrap();
        let (mut send, mut recv) = conn.accept_bi().await.unwrap();
        let head = recv.read_to_end(1024).await.unwrap();
        assert_matches!(Frame::decode(&mut &head[..]), Ok(Frame::Headers(_)));
        let mut block = BytesMut::new();
        qpack::encode_stateless(
            &mut block,
            &Header::response(
                StatusCode::OK,
                http::HeaderMap::new(),
                http::Extensions::new(),
            ),
        )
        .unwrap();
        let mut response = BytesMut::new();
        Frame::headers(block.freeze()).encode_with_payload(&mut response);
        send.write_all(&response).await.unwrap();
        send.finish().unwrap();

        credit_rx.await.unwrap();
        conn.set_max_concurrent_uni_streams(quinn::VarInt::from_u32(1));
        let mut control = conn.accept_uni().await.unwrap();
        assert_eq!(client_stream_type(&mut control).await, StreamType::CONTROL);
        conn.set_max_concurrent_uni_streams(quinn::VarInt::from_u32(3));
        settings_tx.send(()).unwrap();
        // Closing the control stream would be a connection error.
        (conn, control)
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(client_fut, server_fut);
    })
    .await
    .expect("the driver did not open its critical streams after credit arrived");
}

#[tokio::test]
async fn client_sets_up_critical_streams_in_order() {
    init_tracing();
    let mut pair = Pair::default();
    let server = pair.server_inner();
    let (done_tx, done_rx) = oneshot::channel();

    let client_fut = async {
        let (mut driver, _send_request) = client::builder()
            .qpack_encoder_table_capacity(4096)
            .qpack_max_table_capacity(128)
            .build::<_, _, Bytes>(pair.client().await)
            .await
            .unwrap();
        tokio::select! {
            biased;
            _ = done_rx => {}
            error = driver.wait_idle() => panic!("connection failed: {error}"),
        }
    };

    let server_fut = async {
        let conn = server.accept().await.unwrap().await.unwrap();
        // A dynamic table lets the client's encoder send its first instruction.
        let mut settings = Settings::default();
        settings
            .insert(frame::SettingId::QPACK_MAX_TABLE_CAPACITY, 4096)
            .unwrap();
        let mut buf = BytesMut::new();
        StreamType::CONTROL.encode(&mut buf);
        Frame::<Bytes>::Settings(settings).encode(&mut buf);
        let mut server_control = conn.open_uni().await.unwrap();
        server_control.write_all(&buf).await.unwrap();

        // The control stream carries SETTINGS and then one reserved frame.
        let mut control = conn.accept_uni().await.unwrap();
        assert_eq!(control.id().index(), 0);
        let mut received = BytesMut::new();
        let reserved = loop {
            let chunk = control.read_chunk(usize::MAX, true).await.unwrap().unwrap();
            received.extend_from_slice(&chunk.bytes);
            let mut cursor = std::io::Cursor::new(&received[..]);
            assert_eq!(StreamType::decode(&mut cursor), Ok(StreamType::CONTROL));
            if !matches!(Frame::decode(&mut cursor), Ok(Frame::Settings(_))) {
                continue;
            }
            let (Ok(ty), Ok(len)) = (VarInt::decode(&mut cursor), VarInt::decode(&mut cursor))
            else {
                continue;
            };
            if cursor.remaining() as u64 >= len.into_inner() {
                break (ty.into_inner(), len.into_inner());
            }
        };
        let n = (reserved.0 - 0x21) / 0x1f;
        assert_eq!((reserved.0 - 0x21) % 0x1f, 0);
        assert_eq!(reserved.1, n % 4);

        // Decoder stream first, encoder second. Each writes its type only with its
        // first instruction: Set Dynamic Table Capacity, then Insert Count Increment.
        let mut decoder = conn.accept_uni().await.unwrap();
        let mut encoder = conn.accept_uni().await.unwrap();
        assert_eq!((decoder.id().index(), encoder.id().index()), (1, 2));
        let mut received = BytesMut::new();
        while received.len() < 2 {
            let chunk = encoder.read_chunk(usize::MAX, true).await.unwrap().unwrap();
            received.extend_from_slice(&chunk.bytes);
        }
        assert_eq!(received[0], 0x02);
        assert_eq!(received[1] & 0xe0, 0x20);
        let idle = tokio::time::timeout(Duration::from_millis(100), decoder.read_chunk(1, true));
        assert!(idle.await.is_err(), "the decoder stream sent data");

        let mut instructions = BytesMut::new();
        StreamType::ENCODER.encode(&mut instructions);
        qpack::DynamicTableSizeUpdate(128).encode(&mut instructions);
        qpack::InsertWithoutNameRef::new("foo", "bar")
            .encode(&mut instructions)
            .unwrap();
        let mut server_encoder = conn.open_uni().await.unwrap();
        server_encoder.write_all(&instructions).await.unwrap();
        let mut received = BytesMut::new();
        while received.len() < 2 {
            let chunk = decoder.read_chunk(usize::MAX, true).await.unwrap().unwrap();
            received.extend_from_slice(&chunk.bytes);
        }
        assert_eq!(StreamType::decode(&mut received), Ok(StreamType::DECODER));
        assert_eq!(
            qpack::InsertCountIncrement::decode(&mut received),
            Ok(Some(qpack::InsertCountIncrement(1)))
        );
        done_tx.send(()).unwrap();
        (conn, server_control, server_encoder)
    };

    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(client_fut, server_fut);
    })
    .await
    .expect("the client did not set up its critical streams");
}

#[tokio::test]
async fn grease_disabled_on_control_stream() {
    init_tracing();
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut pair = Pair::default();
        let endpoint = pair.server_inner();
        let (client_quic, server_quic) = tokio::join!(pair.client_inner(), async {
            endpoint.accept().await.unwrap().await.unwrap()
        });
        let (mut client, _send_request) = client::builder()
            .send_grease(false)
            .build::<_, _, Bytes>(http3_quinn::Connection::new(client_quic.clone()))
            .await
            .unwrap();
        let mut server = server::builder()
            .send_grease(false)
            .build::<_, Bytes>(http3_quinn::Connection::new(server_quic.clone()))
            .await
            .unwrap();

        // GOAWAY marks the end of the initial bytes without closing the stream.
        client.shutdown(0).await.unwrap();
        server.shutdown(0).await.unwrap();

        let settings = Settings::try_from(Config {
            send_grease: false,
            ..Config::default()
        })
        .unwrap();
        let mut expected = BytesMut::new();
        StreamType::CONTROL.encode(&mut expected);
        Frame::<Bytes>::Settings(settings).encode(&mut expected);
        Frame::<Bytes>::Goaway(VarInt::from_u32(0)).encode(&mut expected);

        for (role, peer) in [("client", server_quic), ("server", client_quic)] {
            let mut control = peer.accept_uni().await.unwrap();
            let mut received = vec![0; expected.len()];
            control.read_exact(&mut received).await.unwrap();
            assert_eq!(
                received.as_slice(),
                expected.as_ref(),
                "{role} control stream"
            );
        }
    })
    .await
    .expect("timed out reading the control streams");
}

#[tokio::test]
async fn goaway_from_server_not_request_id() {
    init_tracing();
    let mut pair = Pair::default();
    let server = pair.server_inner();

    let client_fut = async {
        let connection = pair.client_inner().await;
        let mut control_stream = connection.open_uni().await.unwrap();

        let mut buf = BytesMut::new();
        StreamType::CONTROL.encode(&mut buf);
        control_stream.write_all(&buf[..]).await.unwrap();
        control_stream.finish().unwrap(); // close the client control stream immediately

        let (mut driver, _send) = client::new(http3_quinn::Connection::new(connection))
            .await
            .unwrap();

        assert_matches!(
            future::poll_fn(|cx| driver.poll_close(cx)).await,
            ConnectionError::Local {
                error: LocalError::Application {
                    code: Code::H3_ID_ERROR,
                    ..
                }
            }
        )
    };

    let server_fut = async {
        let conn = server.accept().await.unwrap().await.unwrap();
        let mut control_stream = conn.open_uni().await.unwrap();

        let mut buf = BytesMut::new();
        StreamType::CONTROL.encode(&mut buf);
        Frame::<Bytes>::Settings(Settings::default()).encode(&mut buf);

        //= https://www.rfc-editor.org/rfc/rfc9114#section-7.2.6
        //= type=test
        //# A client MUST treat receipt of a GOAWAY frame containing a stream ID
        //# of any other type as a connection error of type H3_ID_ERROR.

        // StreamId(index=0 << 2 | dir=Uni << 1 | initiator=Server as u64)
        Frame::<Bytes>::Goaway(VarInt(0u64 << 2 | 0 << 1 | 1)).encode(&mut buf);
        control_stream.write_all(&buf[..]).await.unwrap();

        tokio::time::sleep(Duration::from_secs(10)).await;
    };

    tokio::select! { _ = server_fut => panic!("client resolved first"), _ = client_fut => () };
}

#[tokio::test]
async fn graceful_shutdown_server_rejects() {
    init_tracing();
    let mut pair = Pair::default();
    let mut server = pair.server();

    let client_fut = async {
        let (mut driver, mut send_request) = client::new(pair.client().await).await.unwrap();
        let requests = async {
            let mut first = send_request
                .send_request(Request::get("http://no.way").body(()).unwrap())
                .await
                .unwrap();
            let mut rejected = send_request
                .send_request(Request::get("http://no.way").body(()).unwrap())
                .await
                .unwrap();
            // The server accepts `first` before shutting down, so its GOAWAY
            // names `rejected`, which must not be reported as retryable.
            goaway_published(&send_request, 4).await;
            assert_matches!(first.recv_response().await, Ok(_));
            assert_matches!(
                rejected.recv_response().await,
                Err(StreamError::GoawayRejected { stream_id, boundary })
                    if stream_id.into_inner() == 4 && boundary.into_inner() == 4
            );
        };
        tokio::select! { biased; _ = requests => (), error = driver.wait_idle() => panic!("connection failed: {error}") }
    };

    let server_fut = async {
        let conn = server.next().await;
        let mut incoming = server::Connection::new(conn).await.unwrap();
        let request_resolver = incoming.accept().await.unwrap().unwrap();
        let (_, stream) = request_resolver.resolve_request().await.unwrap();
        incoming.shutdown(0).await.unwrap();
        response(stream).await;
        assert_matches!(incoming.accept().await.map(|x| x.map(|_| ())), Ok(None));
        server.endpoint.wait_idle().await;
    };

    tokio::join!(server_fut, client_fut);
}

#[tokio::test]
async fn graceful_shutdown_goaway_identifies_first_unprocessed_request() {
    init_tracing();
    // Accepting stream 0 before `shutdown(0)`, or allowing one request with
    // `shutdown(1)` before any arrives, must both advertise GOAWAY(4):
    // stream 0 is processed and stream 4 is rejected.
    for accept_before_shutdown in [true, false] {
        let mut pair = Pair::default();
        let mut server = pair.server();
        let (goaway_tx, goaway_rx) = oneshot::channel();
        let (done_tx, done_rx) = oneshot::channel::<()>();

        let server_fut = async {
            let mut incoming = server::Connection::new(server.next().await).await.unwrap();
            let stream = if accept_before_shutdown {
                let (_, stream) = get_stream_blocking(&mut incoming).await.unwrap();
                incoming.shutdown(0).await.unwrap();
                goaway_tx.send(()).unwrap();
                stream
            } else {
                incoming.shutdown(1).await.unwrap();
                goaway_tx.send(()).unwrap();
                get_stream_blocking(&mut incoming).await.unwrap().1
            };
            response(stream).await;
            assert!(incoming.accept().await.unwrap().is_none());
            // Keep the connection open until the peer observed the reset.
            let _ = done_rx.await;
        };

        let peer = async {
            let connection = pair.client_inner().await;
            let mut control = connection.open_uni().await.unwrap();
            let mut buf = BytesMut::new();
            StreamType::CONTROL.encode(&mut buf);
            Frame::<Bytes>::Settings(Settings::default()).encode(&mut buf);
            control.write_all(&buf).await.unwrap();

            let mut request = BytesMut::new();
            let mut block = BytesMut::new();
            qpack::encode_stateless(
                &mut block,
                &Header::request(
                    http::Method::GET,
                    "https://localhost/".parse().unwrap(),
                    http::HeaderMap::new(),
                    http::Extensions::new(),
                )
                .unwrap(),
            )
            .unwrap();
            Frame::headers(block.to_vec()).encode_with_payload(&mut request);

            let open_request = async || {
                let (mut send, recv) = connection.open_bi().await.unwrap();
                send.write_all(&request).await.unwrap();
                send.finish().unwrap();
                recv
            };
            let mut processed = if accept_before_shutdown {
                let recv = open_request().await;
                goaway_rx.await.unwrap();
                recv
            } else {
                goaway_rx.await.unwrap();
                open_request().await
            };
            let mut rejected = open_request().await;

            let (goaway, _server_streams) =
                read_peer_control_stream(&connection, |frame| match frame {
                    Frame::Goaway(id) => Some(id.into_inner()),
                    _ => None,
                })
                .await;
            assert_eq!(goaway, 4);
            assert!(!processed.read_to_end(1024).await.unwrap().is_empty());
            assert_matches!(
                rejected.read_to_end(1024).await,
                Err(quinn::ReadToEndError::Read(quinn::ReadError::Reset(code)))
                    if code.into_inner() == Code::H3_REQUEST_REJECTED.value()
            );
            done_tx.send(()).unwrap();
        };

        tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(server_fut, peer);
        })
        .await
        .unwrap();
    }
}

/// Reads the peer's control stream until `find` returns a value.
///
/// Returns every peer stream it accepted as well: dropping a quinn receive stream sends
/// STOP_SENDING, which the peer treats as closing a critical stream.
async fn read_peer_control_stream<T>(
    connection: &quinn::Connection,
    mut find: impl FnMut(Frame<frame::PayloadLen>) -> Option<T>,
) -> (T, Vec<quinn::RecvStream>) {
    let mut streams = Vec::new();
    loop {
        let mut recv = connection.accept_uni().await.unwrap();
        let mut buf = BytesMut::new();
        if let Some(chunk) = recv.read_chunk(usize::MAX, true).await.unwrap() {
            buf.extend_from_slice(&chunk.bytes);
        }
        if StreamType::decode(&mut buf.clone()).ok() != Some(StreamType::CONTROL) {
            streams.push(recv);
            continue;
        }
        StreamType::decode(&mut buf).unwrap();
        loop {
            let mut cursor = std::io::Cursor::new(&buf[..]);
            let result = Frame::decode(&mut cursor);
            let consumed = cursor.position() as usize;
            match result {
                Ok(frame) => {
                    buf.advance(consumed);
                    if let Some(found) = find(frame) {
                        streams.push(recv);
                        return (found, streams);
                    }
                }
                Err(frame::FrameError::UnknownFrame(_)) => buf.advance(consumed),
                Err(frame::FrameError::Incomplete(_)) => {
                    let chunk = recv.read_chunk(usize::MAX, true).await.unwrap().unwrap();
                    buf.extend_from_slice(&chunk.bytes);
                }
                Err(error) => panic!("invalid peer control frame: {error}"),
            }
        }
    }
}

#[tokio::test]
async fn graceful_shutdown_grace_interval() {
    init_tracing();
    let mut pair = Pair::default();
    let mut server = pair.server();

    let client_fut = async {
        let (mut driver, mut send_request) = client::new(pair.client().await).await.unwrap();

        // Sent as the connection is not shutting down
        let mut first = send_request
            .send_request(Request::get("http://no.way").body(()).unwrap())
            .await
            .unwrap();
        // Sent as the connection is shutting down, but GoAway has not been received yet
        let mut in_flight = send_request
            .send_request(Request::get("http://no.way").body(()).unwrap())
            .await
            .unwrap();
        let first = first.recv_response().await;
        let in_flight = in_flight.recv_response().await;

        // Will not be sent as client's driver already received the GoAway
        let too_late = async move {
            tokio::time::sleep(Duration::from_millis(15)).await;
            request(send_request).await
        };
        let too_late = tokio::select! {
            result = too_late => result,
            error = future::poll_fn(|cx| driver.poll_close(cx)) => {
                panic!("connection closed before GOAWAY rejection: {error:?}");
            }
        };
        assert_matches!(first, Ok(_));
        assert_matches!(in_flight, Ok(_));
        assert_matches!(too_late.unwrap_err(), StreamError::ConnectionClosing);
        drop(driver);
    };

    let server_fut = async {
        let conn = server.next().await;
        let mut incoming = server::Connection::new(conn).await.unwrap();
        let (_, first) = get_stream_blocking(&mut incoming).await.unwrap();
        incoming.shutdown(1).await.unwrap();
        let (_, in_flight) = get_stream_blocking(&mut incoming).await.unwrap();
        response(first).await;
        response(in_flight).await;

        while let Some((_, stream)) = get_stream_blocking(&mut incoming).await {
            response(stream).await;
        }

        // Ensure `too_late` request is executed as the connection is still
        // closing (no QUIC `Close` frame has been fired yet)
        tokio::time::sleep(Duration::from_millis(50)).await;
    };

    tokio::join!(server_fut, client_fut);
}

#[tokio::test]
async fn graceful_shutdown_closes_when_idle() {
    init_tracing();
    let mut pair = Pair::default();
    let mut server = pair.server();

    let client_fut = async {
        let (mut driver, mut send_request) = client::new(pair.client().await).await.unwrap();

        // Make continuous requests, ignoring GoAway because the connection is not driven
        while request(&mut send_request).await.is_ok() {
            tokio::task::yield_now().await;
        }
        assert_matches!(
            future::poll_fn(|cx| { driver.poll_close(cx) }).await,
            ConnectionError::Remote(ConnectionErrorIncoming::ApplicationClose{
                error_code: code,
                ..
            }) if code == Code::H3_NO_ERROR.value()
        );
    };

    let server_fut = async {
        let conn = server.next().await;
        let mut incoming = server::Connection::new(conn).await.unwrap();

        let mut count = 0;

        while let Some(resolver) = incoming.accept().await.expect("accept during shutdown") {
            let (_, stream) = resolver.resolve_request().await.expect("resolve request");
            count += 1;
            if count == 4 {
                incoming.shutdown(2).await.unwrap();
            }

            response(stream).await;
        }
        assert_eq!(count, 6, "shutdown must finish the two allowed requests");
    };

    // Real QUIC handshakes and CI scheduling are not bounded to 100 ms.
    // Wait for both peers so an early completion cannot skip the other side's
    // shutdown assertions. The timeout only guards against a stalled driver.
    tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(server_fut, client_fut);
    })
    .await
    .expect("graceful shutdown stalled");
}

#[tokio::test]
async fn graceful_shutdown_client() {
    init_tracing();
    let mut pair = Pair::default();
    let mut server = pair.server();

    let client_fut = async {
        let (mut driver, mut _send_request) = client::new(pair.client().await).await.unwrap();
        driver.shutdown(0).await.unwrap();
        assert_matches!(
            future::poll_fn(|cx| { driver.poll_close(cx) }).await,
            ConnectionError::Remote(ConnectionErrorIncoming::ApplicationClose{
                error_code: code,
                ..
            }) if code == Code::H3_NO_ERROR.value()
        );
    };

    let server_fut = async {
        let conn = server.next().await;
        let mut incoming = server::Connection::new(conn).await.unwrap();
        assert!(incoming.accept().await.unwrap().is_none());
    };

    tokio::join!(server_fut, client_fut);
}

#[tokio::test]
// This test is to ensure that the server does still process requests even if a stream is started
// but has not sent any data
async fn server_not_blocking_on_idle_request() {
    init_tracing();
    let mut pair = Pair::default();
    let mut server = pair.server();

    let client_fut = async {
        // create a Connection
        let connection = pair.client_inner().await;
        let mut control_stream = connection.open_uni().await.unwrap();

        let mut buf = BytesMut::new();
        StreamType::CONTROL.encode(&mut buf);

        Frame::<Bytes>::Settings(Settings::default()).encode(&mut buf);
        control_stream.write_all(&buf[..]).await.unwrap();

        let mut control_recv = connection.accept_uni().await.unwrap();
        // create a Request stream which is idle
        let mut request_stream = connection.open_bi().await.unwrap();

        let mut buf = BytesMut::new();
        Frame::<Bytes>::headers(Bytes::from("test")).encode(&mut buf);
        request_stream.0.write_all(&buf[..]).await.unwrap();

        let mut buf = BytesMut::new();
        // send a wrong frame to control stream
        Frame::<Bytes>::Data(Bytes::from(
            "this frame should cause the server to respond with an error",
        ))
        .encode(&mut buf);
        tokio::time::sleep(Duration::from_millis(10)).await;

        control_stream.write_all(&buf[..]).await.unwrap();

        let mut buf2 = BytesMut::new();
        control_recv.read(buf2.as_mut()).await.unwrap();

        // no bidirectional stream is started by the server
        // this will fail when server sends the error
        let err = connection
            .accept_bi()
            .await
            .expect_err("connection should error after sending wrong data on control stream");

        assert_matches!(err,
        quinn::ConnectionError::ApplicationClosed(quinn::ApplicationClose { error_code, .. })
            if error_code.into_inner() == Code::H3_FRAME_UNEXPECTED.value()
        );
    };

    let server_fut = async {
        let conn = server.next().await;
        let mut incoming = server::Connection::new(conn).await.unwrap();
        let resolver = incoming.accept().await.unwrap().unwrap();
        let req1 = async move {
            let _ = resolver
                .resolve_request()
                .await
                .err()
                .expect("server should close connection");
        };

        let server = async move {
            let err = incoming.accept().await.err().expect("Connection Error");
            assert_matches!(
                err,
                ConnectionError::Local {
                    error: LocalError::Application {
                        code: Code::H3_FRAME_UNEXPECTED,
                        ..
                    }
                }
            );
        };

        tokio::join!(req1, server);
    };

    let join = async {
        tokio::join!(server_fut, client_fut);
    };

    tokio::select!(
        _ = join => (),
         _ = tokio::time::sleep(Duration::from_secs(100)) => panic!("timeout")
    );
}
async fn request<T, O, B>(mut send_request: T) -> Result<Response<()>, StreamError>
where
    T: BorrowMut<SendRequest<O, B>>,
    O: quic::OpenStreams<B>,
    B: Buf,
{
    let mut request_stream = send_request
        .borrow_mut()
        .send_request(Request::get("http://no.way").body(()).unwrap())
        .await?;
    request_stream.recv_response().await
}

async fn response<S, B>(mut stream: server::RequestStream<S, B>)
where
    S: quic::RecvStream + SendStream<B>,
    B: Buf,
{
    stream
        .send_response(
            Response::builder()
                .status(StatusCode::IM_A_TEAPOT)
                .body(())
                .unwrap(),
        )
        .await
        .unwrap();
    stream.finish().await.unwrap();
}

#[tokio::test]
async fn client_sender_drop_preserves_split_request() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut pair = Pair::default();
        let mut server = pair.server();
        let client = async {
            let (mut driver, mut sender) = client::new(pair.client().await).await.unwrap();
            let clone = sender.clone();
            let stream = sender
                .send_request(Request::post("https://localhost/").body(()).unwrap())
                .await
                .unwrap();
            let (mut send, mut recv) = stream.split();
            drop(sender);
            drop(clone);
            let exchange = async {
                send.send_data(Bytes::from_static(b"upload")).await.unwrap();
                send.finish().await.unwrap();
                assert_eq!(recv.recv_response().await.unwrap().status(), 200);
                let mut body = BytesMut::new();
                while let Some(mut data) = recv.recv_data().await.unwrap() {
                    body.extend_from_slice(&data.copy_to_bytes(data.remaining()));
                }
                assert_eq!(&body[..], b"response");
                assert!(recv.recv_trailers().await.unwrap().is_none());
                assert_eq!(
                    future::poll_fn(|cx| send.poll_stopped(cx)).await.unwrap(),
                    None
                );
            };
            tokio::select! {
                () = exchange => {},
                error = driver.wait_idle() => panic!("driver closed with live request: {error:?}"),
            }
            assert!(driver.get_conn_error().is_none());
            drop(driver);
        };
        let peer = async {
            let mut incoming = server::Connection::new(server.next().await).await.unwrap();
            let (_, mut stream) = incoming
                .accept()
                .await
                .unwrap()
                .unwrap()
                .resolve_request()
                .await
                .unwrap();
            let mut body = BytesMut::new();
            while let Some(mut data) = stream.recv_data().await.unwrap() {
                body.extend_from_slice(&data.copy_to_bytes(data.remaining()));
            }
            assert_eq!(&body[..], b"upload");
            stream.send_response(Response::new(())).await.unwrap();
            stream
                .send_data(Bytes::from_static(b"response"))
                .await
                .unwrap();
            stream.finish().await.unwrap();
            assert!(incoming.accept().await.err().unwrap().is_h3_no_error());
        };
        tokio::join!(client, peer);
    })
    .await
    .expect("split request lifecycle timed out");
}

#[tokio::test]
async fn client_driver_drop_ends_pending_response_and_sender() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut pair = Pair::default();
        let mut server = pair.server();
        let (accepted, seen) = oneshot::channel();
        let client = async {
            let (driver, mut sender) = client::new(pair.client().await).await.unwrap();
            let mut stream = sender
                .send_request(Request::post("https://localhost/").body(()).unwrap())
                .await
                .unwrap();
            seen.await.unwrap();
            let response = stream.recv_response();
            let mut response = std::pin::pin!(response);
            assert!(futures_util::poll!(response.as_mut()).is_pending());
            drop(driver);
            assert_matches!(
                response.await,
                Err(StreamError::ConnectionError(ConnectionError::Local {
                    error: LocalError::Application {
                        code: Code::H3_NO_ERROR,
                        ..
                    }
                }))
            );
            let result = sender
                .send_request(Request::get("https://localhost/next").body(()).unwrap())
                .await
                .map(|_| ());
            assert_matches!(
                result,
                Err(StreamError::ConnectionError(ConnectionError::Local {
                    error: LocalError::Application {
                        code: Code::H3_NO_ERROR,
                        ..
                    }
                }))
            );
        };
        let peer = async {
            let mut incoming = server::Connection::new(server.next().await).await.unwrap();
            let (_, mut stream) = incoming
                .accept()
                .await
                .unwrap()
                .unwrap()
                .resolve_request()
                .await
                .unwrap();
            accepted.send(()).unwrap();
            assert_matches!(
                stream.recv_data().await.map(|_| ()),
                Err(StreamError::ConnectionError(ConnectionError::Remote(
                    ConnectionErrorIncoming::ApplicationClose { error_code, .. }
                ))) if error_code == Code::H3_NO_ERROR.value()
            );
        };
        tokio::join!(client, peer);
    })
    .await
    .expect("driver drop did not wake request");
}

#[tokio::test]
async fn client_driver_drop_preserves_published_error() {
    let mut pair = Pair::default();
    let mut server = pair.server();
    let (ready, seen) = oneshot::channel();
    tokio::join!(
        async {
            let (driver, sender) = client::new(pair.client().await).await.unwrap();
            seen.await.unwrap();
            sender.set_conn_error(
                crate::error::internal_error::InternalConnectionError::new(
                    Code::H3_EXCESSIVE_LOAD,
                    "first error".to_string(),
                )
                .into(),
            );
            drop(driver);
            assert_matches!(
                sender.get_conn_error(),
                Some(crate::error::internal_error::ErrorOrigin::Internal(error))
                    if error.code == Code::H3_EXCESSIVE_LOAD && error.message == "first error"
            );
        },
        async {
            let mut incoming = server::Connection::new(server.next().await).await.unwrap();
            ready.send(()).unwrap();
            assert_matches!(
                incoming.accept().await.map(|_| ()),
                Err(ConnectionError::Remote(
                    ConnectionErrorIncoming::ApplicationClose { error_code, .. }
                )) if error_code == Code::H3_EXCESSIVE_LOAD.value()
            );
        }
    );
}

#[tokio::test]
async fn server_driver_drop_publishes_close_and_preserves_first_error() {
    tokio::time::timeout(Duration::from_secs(5), async {
        // Normal drop, an error published by a stream, and an already handled error.
        for state in 0..3 {
            let expected = if state == 0 {
                Code::H3_NO_ERROR
            } else {
                Code::H3_EXCESSIVE_LOAD
            };
            let mut pair = Pair::default();
            let mut server = pair.server();
            let (started, ready) = oneshot::channel();
            let client = async {
                let (mut driver, mut sender) = client::new(pair.client().await).await.unwrap();
                let _stream = sender
                    .send_request(Request::post("https://localhost/").body(()).unwrap())
                    .await
                    .unwrap();
                started.send(()).unwrap();
                let error = future::poll_fn(|cx| driver.poll_close(cx)).await;
                assert_matches!(
                    error,
                    ConnectionError::Remote(ConnectionErrorIncoming::ApplicationClose {
                        error_code, ..
                    }) if error_code == expected.value()
                );
            };
            let peer = async {
                let mut incoming = server::Connection::new(server.next().await).await.unwrap();
                let (_, mut stream) = incoming
                    .accept()
                    .await
                    .unwrap()
                    .unwrap()
                    .resolve_request()
                    .await
                    .unwrap();
                ready.await.unwrap();
                let receive = stream.recv_data();
                let mut receive = std::pin::pin!(receive);
                assert!(futures_util::poll!(receive.as_mut()).is_pending());
                if state != 0 {
                    let error = crate::error::internal_error::InternalConnectionError::new(
                        expected,
                        "first error".to_string(),
                    );
                    if state == 1 {
                        incoming.set_conn_error(error.into());
                    } else {
                        incoming.inner.handle_connection_error(error);
                    }
                }
                drop(incoming);
                assert_matches!(
                    receive.await.map(|_| ()),
                    Err(StreamError::ConnectionError(ConnectionError::Local {
                        error: LocalError::Application { code, .. }
                    })) if code == expected
                );
            };
            tokio::join!(client, peer);
        }
    })
    .await
    .expect("server driver drop did not complete pending requests");
}

#[tokio::test]
async fn cancelled_shutdown_still_delivers_its_goaway() {
    init_tracing();
    // One byte of stream credit takes GOAWAY into the control stream but not
    // out of it, so the shutdown below is cancelled after the hand-off.
    let mut pair = Pair::default();
    std::sync::Arc::get_mut(&mut pair.config)
        .unwrap()
        .stream_receive_window(quinn::VarInt::from_u32(1));
    let server = pair.server_inner();
    let (cancelled_tx, cancelled_rx) = oneshot::channel();
    let client_fut = async {
        let mut builder = client::builder();
        // Without stream types and SETTINGS, the control stream carries only GOAWAY.
        builder.send_settings(false).send_grease(false);
        let (mut driver, _send_request) = builder
            .build::<_, _, Bytes>(pair.client().await)
            .await
            .unwrap();
        let shutdown = tokio::time::timeout(Duration::from_millis(50), driver.shutdown(0));
        assert!(shutdown.await.is_err(), "GOAWAY was not blocked");
        // Like the first call, a retry returns only once the frame is written.
        let retry = tokio::time::timeout(Duration::from_millis(50), driver.shutdown(0));
        assert!(
            retry.await.is_err(),
            "the retry did not wait for the GOAWAY"
        );
        cancelled_tx.send(()).unwrap();
        // The driver finishes the frame once the server grants credit.
        future::poll_fn(|cx| driver.poll_close(cx)).await
    };
    let server_fut = async {
        let conn = server.accept().await.unwrap().await.unwrap();
        cancelled_rx.await.unwrap();
        let mut control = conn.accept_uni().await.unwrap();
        let mut goaway = [0; 3];
        control.read_exact(&mut goaway).await.unwrap();
        assert_eq!(goaway, [0x07, 0x01, 0x00]);
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::select! {
            error = client_fut => panic!("client closed: {error:?}"),
            () = server_fut => {}
        }
    })
    .await
    .expect("the driver did not finish the cancelled GOAWAY");
}

#[tokio::test]
async fn cancelled_server_shutdown_keeps_a_smaller_goaway_retryable() {
    init_tracing();
    // One byte of client stream credit holds back each GOAWAY after its first byte.
    let mut pair = Pair::default();
    std::sync::Arc::get_mut(&mut pair.client_transport)
        .unwrap()
        .stream_receive_window(quinn::VarInt::from_u32(1));
    let mut server = pair.server();
    let (cancelled_tx, cancelled_rx) = oneshot::channel();
    let client_fut = async {
        let conn = pair.client_inner().await;
        cancelled_rx.await.unwrap();
        let mut control = conn.accept_uni().await.unwrap();
        let mut goaways = [0; 6];
        control.read_exact(&mut goaways).await.unwrap();
        // GOAWAY(4), then GOAWAY(0).
        assert_eq!(goaways, [0x07, 0x01, 0x04, 0x07, 0x01, 0x00]);
    };
    let server_fut = async {
        let mut builder = server::builder();
        // Without stream types and SETTINGS, the control stream carries only GOAWAY.
        builder.send_settings(false).send_grease(false);
        let mut incoming = builder.build(server.next().await).await.unwrap();
        let cancel = Duration::from_millis(50);
        // GOAWAY(4) is handed to the stream, then the call is cancelled.
        let shutdown = tokio::time::timeout(cancel, incoming.shutdown(1));
        assert!(shutdown.await.is_err());
        // GOAWAY(0) waits behind it, so this call is cancelled before the hand-off
        // and must not suppress the retry below.
        let shutdown = tokio::time::timeout(cancel, incoming.shutdown(0));
        assert!(shutdown.await.is_err());
        cancelled_tx.send(()).unwrap();
        incoming.shutdown(0).await.unwrap();
        future::pending::<()>().await
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::select! {
            () = client_fut => {}
            () = server_fut => {}
        }
    })
    .await
    .expect("the smaller GOAWAY was not sent");
}
