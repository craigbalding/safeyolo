use super::*;

async fn response(wire: &[u8]) -> (tokio::io::DuplexStream, tokio::io::DuplexStream) {
    let (reader, mut peer) = tokio::io::duplex(4096);
    peer.write_all(wire).await.unwrap();
    (reader, peer)
}

#[tokio::test(start_paused = true)]
async fn framed_responses_finish_before_connection_close() {
    for wire in [
        b"HTTP/1.1 428 Approval Required\r\nContent-Length: 2\r\n\r\n{}".as_slice(),
        b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 428 Approval Required\r\nContent-Length: 2\r\n\r\n{}",
        b"HTTP/1.1 428 Approval Required\r\nTransfer-Encoding: ChUnKeD\r\n\r\n1;fixture=yes\r\n{\r\n1\r\n}\r\n0\r\nX-Fixture: done\r\n\r\n",
    ] {
        let (mut reader, _peer) = response(wire).await;
        let reply = timeout(
            Duration::from_millis(100),
            receive(&mut reader, "framed fixture", "CONNECT"),
        )
        .await
        .expect("a framed refusal must finish without EOF");
        assert_eq!(reply.status, 428);
        assert_eq!(reply.json(), json!({}));
    }
}

#[tokio::test(start_paused = true)]
async fn empty_responses_and_successful_connect_leave_following_bytes_unread() {
    for (method, head) in [
        ("GET", "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"),
        ("GET", "HTTP/1.1 204 No Content\r\n\r\n"),
        ("GET", "HTTP/1.1 304 Not Modified\r\n\r\n"),
        ("HEAD", "HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\n"),
        ("CONNECT", "HTTP/1.1 200 Connection Established\r\n\r\n"),
    ] {
        let (mut reader, _peer) = response(format!("{head}opaque").as_bytes()).await;
        let reply = timeout(
            Duration::from_millis(100),
            receive(&mut reader, "empty fixture", method),
        )
        .await
        .expect("response has no HTTP body");
        assert!(reply.body.is_empty());
        let mut opaque = [0; 6];
        timeout(Duration::from_millis(100), reader.read_exact(&mut opaque))
            .await
            .expect("tunnel bytes must remain available")
            .unwrap();
        assert_eq!(&opaque, b"opaque");
    }
}

#[tokio::test]
async fn connection_close_still_frames_a_body_without_a_length() {
    let (mut reader, peer) = response(b"HTTP/1.1 200 OK\r\n\r\nclosed").await;
    drop(peer);
    assert_eq!(
        receive(&mut reader, "close fixture", "GET").await.body,
        b"closed"
    );
}

#[tokio::test]
#[should_panic(expected = "truncated body: expected 4 bytes, received 3")]
async fn truncated_content_length_fails() {
    let (mut reader, peer) =
        response(b"HTTP/1.1 428 Approval Required\r\nContent-Length: 4\r\n\r\nabc").await;
    drop(peer);
    receive(&mut reader, "truncated fixture", "CONNECT").await;
}

#[tokio::test]
#[should_panic(expected = "truncated body: expected 4 bytes, received 3")]
async fn truncated_chunk_data_fails() {
    let (mut reader, peer) =
        response(b"HTTP/1.1 428 Approval Required\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nabc")
            .await;
    drop(peer);
    receive(&mut reader, "truncated fixture", "CONNECT").await;
}

#[tokio::test]
async fn incomplete_or_invalid_chunk_framing_fails() {
    for (body, expected) in [
        ("2\r\n{}", "framing=chunk terminator"),
        ("2\r\n{}\r\n", "UnexpectedEof"),
        ("0\r\nX-Fixture: incomplete\r\n", "framing=chunked trailers"),
        ("invalid\r\n", "InvalidData: chunk length"),
    ] {
        let wire =
            format!("HTTP/1.1 428 Approval Required\r\nTransfer-Encoding: chunked\r\n\r\n{body}");
        let (mut reader, peer) = response(wire.as_bytes()).await;
        drop(peer);
        let error = tokio::spawn(async move {
            receive(&mut reader, "chunk fixture", "CONNECT").await;
        })
        .await
        .expect_err("incomplete or invalid framing must fail")
        .into_panic();
        let message = error.downcast_ref::<String>().unwrap();
        assert!(message.contains(expected), "{message}");
    }
}

#[tokio::test(start_paused = true)]
#[should_panic(expected = "status=Some(428), headers_complete=true, framing=content-length=4")]
async fn incomplete_body_timeout_retains_framing_details() {
    let (mut reader, _peer) =
        response(b"HTTP/1.1 428 Approval Required\r\nContent-Length: 4\r\n\r\nabc").await;
    receive(&mut reader, "timeout fixture", "CONNECT").await;
}
