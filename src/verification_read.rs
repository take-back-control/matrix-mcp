//! Small, fresh, room-scoped verification reads. Never substitute SDK cache.
//!
//! `/joined_members` requires current membership, unlike historical `/members`.
//! Membership is re-read around the encryption lookup. This detects a changed
//! view during the read; it is not an atomic lock against later room changes.
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use matrix_sdk::ruma::UserId;
use reqwest::{Client, Url};
use rmcp::{ErrorData, schemars};
use serde::Serialize;
use serde_json::Value;

const MEMBER_BYTES: usize = 64 * 1024;
const ENCRYPTION_BYTES: usize = 4096;
pub const MAX_MEMBERS: u32 = 16;

#[derive(Debug, Serialize, schemars::JsonSchema)]
pub struct VerificationState {
    pub source: &'static str,
    pub room_id: String,
    pub user_id: String,
    pub joined_user_ids: Vec<String>,
    pub encryption_algorithm: Option<String>,
    /// Conservative observation start: before the final live membership read.
    pub observed_at_unix_ms: u64,
    pub truncated: bool,
}

fn error(message: impl Into<String>) -> ErrorData {
    ErrorData::internal_error(message.into(), None)
}

fn endpoint(base: &Url, room: &str, suffix: &[&str]) -> Result<Url, ErrorData> {
    let mut url = base.clone();
    url.set_query(None);
    url.set_fragment(None);
    url.path_segments_mut()
        .map_err(|()| error("invalid configured homeserver base"))?
        .pop_if_empty()
        .extend(["_matrix", "client", "v3", "rooms", room])
        .extend(suffix);
    Ok(url)
}

async fn json_read(
    http: &Client,
    url: Url,
    token: &str,
    cap: usize,
    absent_allowed: bool,
) -> Result<Option<Value>, ErrorData> {
    let mut response = http
        .get(url)
        .bearer_auth(token)
        .send()
        .await
        .map_err(|_| error("live room verification transport failed"))?;
    let status = response.status();
    if status == reqwest::StatusCode::UNAUTHORIZED {
        // Closed text preserves the existing auth-expiry eviction behavior;
        // untrusted response bodies and credentials never reach diagnostics.
        return Err(error("M_UNKNOWN_TOKEN from live room verification"));
    }
    if absent_allowed && status == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    if status != reqwest::StatusCode::OK {
        return Err(error(format!(
            "live room verification refused with HTTP {}",
            status.as_u16()
        )));
    }
    if response.content_length().is_some_and(|n| n > cap as u64) {
        return Err(error("live room verification response exceeds byte bound"));
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| error("live room verification response incomplete"))?
    {
        if chunk.len() > cap.saturating_sub(bytes.len()) {
            return Err(error("live room verification response exceeds byte bound"));
        }
        bytes.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|_| error("live room verification response is not valid JSON"))
}

fn members(value: Option<&Value>, user: &str, limit: u32) -> Result<Vec<String>, ErrorData> {
    let joined = value
        .and_then(|v| v.get("joined"))
        .and_then(Value::as_object)
        .ok_or_else(|| error("live joined-member response shape invalid"))?;
    if joined.len() > limit as usize {
        return Err(error("live room verification member bound exceeded"));
    }
    if !joined.contains_key(user)
        || joined
            .iter()
            .any(|(id, info)| UserId::parse(id).is_err() || !info.is_object())
    {
        return Err(error("live joined-member identity unverified"));
    }
    let mut result: Vec<_> = joined.keys().cloned().collect();
    result.sort();
    Ok(result)
}

async fn read_once(
    base: &Url,
    token: &str,
    user: &str,
    room: &str,
    limit: u32,
) -> Result<VerificationState, ErrorData> {
    let http = Client::builder()
        .use_rustls_tls()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(5))
        .build()
        .map_err(|_| error("cannot build live room verification transport"))?;
    let joined_url = endpoint(base, room, &["joined_members"])?;
    let encryption_url = endpoint(base, room, &["state", "m.room.encryption"])?;
    let before = members(
        json_read(&http, joined_url.clone(), token, MEMBER_BYTES, false)
            .await?
            .as_ref(),
        user,
        limit,
    )?;
    let encryption = json_read(&http, encryption_url, token, ENCRYPTION_BYTES, true).await?;
    let algorithm = match encryption {
        None => None,
        Some(value) => Some(
            value
                .get("algorithm")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty() && s.len() <= 128)
                .ok_or_else(|| error("live encryption response shape invalid"))?
                .to_owned(),
        ),
    };
    let observed_at_unix_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
        .ok_or_else(|| error("live verification clock unavailable"))?;
    let after = members(
        json_read(&http, joined_url, token, MEMBER_BYTES, false)
            .await?
            .as_ref(),
        user,
        limit,
    )?;
    if before != after {
        return Err(error("room membership changed during live verification"));
    }
    Ok(VerificationState {
        source: "homeserver",
        room_id: room.to_owned(),
        user_id: user.to_owned(),
        joined_user_ids: after,
        encryption_algorithm: algorithm,
        observed_at_unix_ms,
        truncated: false,
    })
}

pub fn validate_limit(limit: u32) -> Result<(), ErrorData> {
    if !(1..=MAX_MEMBERS).contains(&limit) {
        return Err(ErrorData::invalid_params(
            "max_members must be between 1 and 16",
            None,
        ));
    }
    Ok(())
}

pub async fn read(
    base: &Url,
    token: &str,
    user: &str,
    room: &str,
    limit: u32,
) -> Result<VerificationState, ErrorData> {
    validate_limit(limit)?;
    tokio::time::timeout(
        Duration::from_secs(8),
        read_once(base, token, user, room, limit),
    )
    .await
    .map_err(|_| error("live room verification timed out"))?
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use serde_json::json;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{method, path},
    };

    const USER: &str = "@bot:example.test";
    const ROOM: &str = "!fixture:example.test";
    const JOIN: &str = "/_matrix/client/v3/rooms/!fixture:example.test/joined_members";
    const ENC: &str = "/_matrix/client/v3/rooms/!fixture:example.test/state/m.room.encryption";

    async fn encryption(server: &MockServer) {
        Mock::given(method("GET"))
            .and(path(ENC))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"algorithm":"m.megolm.v1.aes-sha2"})),
            )
            .mount(server)
            .await;
    }

    #[tokio::test]
    async fn reads_live_twice_and_returns_only_bounded_metadata() {
        let server = MockServer::start().await;
        encryption(&server).await;
        Mock::given(method("GET"))
            .and(path(JOIN))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"joined": {
                USER:{"display_name":"not returned","avatar_url":"not returned"},
                "@human:example.test":{}
            }})))
            .expect(2)
            .mount(&server)
            .await;
        let result = read(
            &Url::parse(&server.uri()).unwrap(),
            "synthetic-token",
            USER,
            ROOM,
            2,
        )
        .await
        .unwrap();
        assert_eq!(result.joined_user_ids, [USER, "@human:example.test"]);
        assert_eq!(result.source, "homeserver");
        assert!(!result.truncated);
        assert!(result.observed_at_unix_ms > 0);
        assert!(
            !serde_json::to_string(&result)
                .unwrap()
                .contains("not returned")
        );
        for request in server.received_requests().await.unwrap() {
            assert_eq!(request.headers["authorization"], "Bearer synthetic-token");
            assert_eq!(request.method, reqwest::Method::GET);
        }
    }

    #[tokio::test]
    async fn membership_change_or_extra_member_is_refused() {
        let server = MockServer::start().await;
        encryption(&server).await;
        let count = Arc::new(AtomicUsize::new(0));
        Mock::given(method("GET"))
            .and(path(JOIN))
            .respond_with(move |_: &wiremock::Request| {
                let n = count.fetch_add(1, Ordering::SeqCst);
                ResponseTemplate::new(200).set_body_json(if n == 0 {
                    json!({"joined":{USER:{}}})
                } else {
                    json!({"joined":{USER:{},"@other:example.test":{}}})
                })
            })
            .mount(&server)
            .await;
        let result = read(
            &Url::parse(&server.uri()).unwrap(),
            "synthetic",
            USER,
            ROOM,
            2,
        )
        .await;
        assert!(result.unwrap_err().message.contains("membership changed"));
        let result = read(
            &Url::parse(&server.uri()).unwrap(),
            "synthetic",
            USER,
            ROOM,
            1,
        )
        .await;
        assert!(result.unwrap_err().message.contains("member bound"));
    }

    #[tokio::test]
    async fn redirects_never_receive_the_bearer_and_auth_errors_are_closed() {
        let destination = MockServer::start().await;
        for status in [302, 401, 403] {
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .respond_with(
                    ResponseTemplate::new(status)
                        .insert_header("location", destination.uri())
                        .set_body_string("do not echo server-controlled text"),
                )
                .mount(&server)
                .await;
            let error = read(
                &Url::parse(&server.uri()).unwrap(),
                "synthetic",
                USER,
                ROOM,
                2,
            )
            .await
            .unwrap_err();
            assert!(!error.message.contains("server-controlled"));
            assert_eq!(error.message.contains("M_UNKNOWN_TOKEN"), status == 401);
        }
        assert!(destination.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn oversized_malformed_or_nonmember_responses_refuse() {
        for response in [
            ResponseTemplate::new(200).set_body_string("x".repeat(MEMBER_BYTES + 1)),
            ResponseTemplate::new(200).set_body_string("not-json"),
            ResponseTemplate::new(200).set_body_json(json!({"joined":{}})),
            ResponseTemplate::new(200).set_body_json(json!({"joined":{USER:null}})),
        ] {
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .respond_with(response)
                .mount(&server)
                .await;
            assert!(
                read(
                    &Url::parse(&server.uri()).unwrap(),
                    "synthetic",
                    USER,
                    ROOM,
                    2
                )
                .await
                .is_err()
            );
        }
    }

    #[tokio::test]
    async fn chunked_body_is_refused_before_waiting_for_its_end() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let writer = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0; 4096];
            assert!(stream.read(&mut request).await.unwrap() > 0);
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
                .await
                .unwrap();
            for n in [512, 513] {
                stream
                    .write_all(format!("{n:x}\r\n").as_bytes())
                    .await
                    .unwrap();
                stream.write_all(&vec![b'x'; n]).await.unwrap();
                stream.write_all(b"\r\n").await.unwrap();
            }
            // No terminating chunk: buffering the whole response would hang.
            std::future::pending::<()>().await;
        });
        let result = tokio::time::timeout(
            Duration::from_secs(1),
            json_read(
                &Client::new(),
                Url::parse(&format!("http://{address}")).unwrap(),
                "synthetic",
                1024,
                false,
            ),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert!(result.message.contains("byte bound"));
        writer.abort();
    }

    #[tokio::test]
    async fn invalid_limits_never_open_a_connection_and_absent_encryption_is_explicit() {
        let server = MockServer::start().await;
        for limit in [0, MAX_MEMBERS + 1] {
            assert!(
                read(
                    &Url::parse(&server.uri()).unwrap(),
                    "synthetic",
                    USER,
                    ROOM,
                    limit
                )
                .await
                .is_err()
            );
        }
        assert!(server.received_requests().await.unwrap().is_empty());
        Mock::given(method("GET"))
            .and(path(JOIN))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"joined":{USER:{}}})))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(ENC))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;
        let result = read(
            &Url::parse(&server.uri()).unwrap(),
            "synthetic",
            USER,
            ROOM,
            1,
        )
        .await
        .unwrap();
        assert_eq!(result.encryption_algorithm, None);
    }

    #[test]
    fn opaque_room_component_cannot_change_request_path() {
        let url = endpoint(
            &Url::parse("https://example.test/prefix/").unwrap(),
            "!a/b:example.test",
            &["joined_members"],
        )
        .unwrap();
        assert_eq!(
            url.path(),
            "/prefix/_matrix/client/v3/rooms/!a%2Fb:example.test/joined_members"
        );
    }
}
