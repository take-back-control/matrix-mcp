//! Says in plain words why the service behind this server did not do its part.

use std::future::Future;
use std::time::Duration;

use matrix_sdk::HttpError;
use matrix_sdk::ruma::api::client::uiaa::UiaaResponse;
use matrix_sdk::ruma::api::error::{ErrorKind, FromHttpResponseError};
use rmcp::ErrorData;
use tracing::{Instrument as _, Span};

const SERVER: &str = "the homeserver";

/// What a status code means, and what to do next.
pub fn status(code: u16) -> String {
    match code {
        413 => format!("this is too large for {SERVER} (HTTP 413)"),
        429 => format!("{SERVER} gets too many requests (HTTP 429); try again in a minute"),
        507 => format!("{SERVER} has no space left for this account (HTTP 507)"),
        502..=504 => {
            format!("{SERVER} is not available right now (HTTP {code}); try again in a few minutes")
        }
        500..=599 => {
            format!("{SERVER} had an internal error (HTTP {code}); if it stays, its logs say more")
        }
        _ => format!("{SERVER} answered with HTTP {code}"),
    }
}

/// Why there was no usable answer. Leaves the address out: it can hold names.
pub fn transport(error: &::reqwest::Error) -> String {
    no_answer(error.is_connect(), error.is_timeout(), error)
}

fn no_answer(connect: bool, timeout: bool, error: &dyn std::error::Error) -> String {
    if connect {
        let mut cause = error.source();
        while let Some(inner) = cause.and_then(std::error::Error::source) {
            cause = Some(inner);
        }
        let cause = match cause.map(ToString::to_string) {
            // The text of a certificate error lists host names.
            Some(text) if text.contains("certificate") => " (its certificate is not valid)".into(),
            Some(text) => format!(" ({text})"),
            None => String::new(),
        };
        format!("{SERVER} cannot be reached{cause}; try again in a few minutes")
    } else if timeout {
        format!("{SERVER} did not answer in time")
    } else {
        format!("the connection to {SERVER} broke off")
    }
}

/// The answer was readable, but is not what a homeserver says.
pub const NOT_MATRIX: &str =
    "the homeserver gave an answer that is not Matrix data, perhaps a maintenance page";

const CHECK_FIRST: &str =
    "If this call changes something, check whether it did before you repeat it";

/// The time a tool that only reads gets; callers do not wait much longer.
pub const READ_TIME: Duration = Duration::from_secs(50);

/// The time a tool that changes something gets. Three tries of 30 seconds fit
/// in; a homeserver can also ask to wait for minutes before the next try, and
/// then the change must not happen long after the caller gave up.
pub const CHANGE_TIME: Duration = Duration::from_mins(2);

/// A download has a minute of its own, after the event was read.
pub const DOWNLOAD_TIME: Duration = Duration::from_secs(90);

/// After this time a deletion begins no further edit of the message.
pub const EDITS_TIME: Duration = Duration::from_secs(100);

/// After this time a bulk send begins no further room.
pub const BULK_TIME: Duration = Duration::from_secs(45);

/// Tries per request. Without a limit the SDK repeats one for up to 15 minutes
/// while the homeserver answers with 429 or a 5xx.
pub const TRIES: usize = 3;

/// The body of a tool.
pub trait Body<T>: Future<Output = Result<T, ErrorData>> + Send + Sized {
    /// Runs for at most `limit`, so that the caller gets an answer. Stops the
    /// work; steps that belong together go into [`to_the_end`].
    fn within(
        self,
        limit: Duration,
        span: Span,
    ) -> impl Future<Output = Result<T, ErrorData>> + Send {
        let run = tokio::time::timeout(limit, self.instrument(span));
        async move {
            run.await.unwrap_or_else(|_| {
                Err(ErrorData::internal_error(
                    format!(
                        "{SERVER} did not do this within {} seconds; it may be busy or in \
                         maintenance. {CHECK_FIRST}",
                        limit.as_secs()
                    ),
                    None,
                ))
            })
        }
    }
}

impl<T, F: Future<Output = Result<T, ErrorData>> + Send> Body<T> for F {}

/// Runs steps that belong together, such as making a chat and marking it as a
/// direct one, even when the time of the tool runs out in between.
pub async fn to_the_end<T: Send + 'static>(
    work: impl Future<Output = Result<T, ErrorData>> + Send + 'static,
) -> Result<T, ErrorData> {
    let limit = CHANGE_TIME + Duration::from_secs(30);
    tokio::spawn(work.within(limit, Span::current()))
        .await
        .map_err(|e| ErrorData::internal_error(e.to_string(), None))?
}

/// A failed call of the SDK. `what` is kept for the rarer causes.
pub fn failed(what: &str, error: impl Into<matrix_sdk::Error>) -> ErrorData {
    let error = error.into();
    let other = || format!("{what}: {error}");
    match &error {
        // A full disk that the homeserver reports is its own.
        matrix_sdk::Error::Http(http) => {
            ErrorData::internal_error(reason(http).unwrap_or_else(other), None)
        }
        _ => full_disk(ErrorData::internal_error(other(), None)),
    }
}

/// The store of this server is on a disk without space. The texts of `SQLite`
/// and the system do not say whose disk it is, and some name its path. Only for
/// errors of the store: a caller or another server can write the same words.
pub fn full_disk(mut error: ErrorData) -> ErrorData {
    if ["database or disk is full", "No space left on device"]
        .iter()
        .any(|text| error.message.contains(text))
    {
        tracing::error!(error = %error.message, "the disk of this server is full");
        error.message = format!(
            "the disk of this Matrix MCP server is full; its keys and messages are safe. The \
             person who runs the server has to free space. {CHECK_FIRST}"
        )
        .into();
    }
    error
}

fn reason(error: &HttpError) -> Option<String> {
    match error {
        HttpError::Reqwest(error) => {
            let text = no_answer(error.is_connect(), error.is_timeout(), error);
            Some(if error.is_connect() {
                text
            } else {
                format!("{text}. {CHECK_FIRST}")
            })
        }
        HttpError::Cached(inner) => reason(inner),
        HttpError::Api(error) => match error.as_ref() {
            FromHttpResponseError::Server(UiaaResponse::MatrixError(error)) => {
                match error.error_kind() {
                    Some(ErrorKind::LimitExceeded(_)) => Some(status(429)),
                    // "Internal server error" is all that it says with this.
                    Some(ErrorKind::Unknown) if error.status_code.as_u16() == 500 => {
                        Some(format!("{}. {CHECK_FIRST}", status(500)))
                    }
                    // The homeserver gave its own reason.
                    Some(_) => None,
                    None => Some(match error.status_code.as_u16() {
                        // A homeserver gives its reason with these.
                        code @ (401 | 403) => format!(
                            "something before {SERVER}, such as a proxy, refused this (HTTP \
                             {code}); the person who runs it can say why"
                        ),
                        // The proxy gave up; the homeserver may have gone on.
                        code @ (500 | 502 | 504) => format!("{}. {CHECK_FIRST}", status(code)),
                        code => status(code),
                    }),
                }
            }
            FromHttpResponseError::Deserialization(_) => {
                Some(format!("{NOT_MATRIX}. {CHECK_FIRST}"))
            }
            _ => None,
        },
        _ => None,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn a_full_disk_is_named_without_its_path() {
        let refused = "could not read the Olm account in /data/devices/x: Failed to run \
                       migrations: database or disk is full; refusing to open it";
        let error = full_disk(ErrorData::internal_error(refused, None));
        assert!(error.message.contains("server is full"));
        assert!(!error.message.contains("/data"));
        let other = full_disk(ErrorData::internal_error("room.send: refused", None));
        assert_eq!(other.message, "room.send: refused");
        let sending = std::io::Error::other("database or disk is full");
        let error = failed("room.send", matrix_sdk::Error::Io(sending));
        assert!(error.message.contains("server is full"), "{error}");
    }

    #[test]
    fn a_status_names_the_reason() {
        for (code, word) in [
            (413, "too large"),
            (429, "in a minute"),
            (500, "logs"),
            (503, "not available"),
            (507, "no space"),
            (403, "answered with HTTP 403"),
            (418, "418"),
        ] {
            assert!(status(code).contains(word), "{}", status(code));
        }
    }

    #[tokio::test]
    async fn a_failed_connection_names_the_cause_but_not_the_address() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let get = || {
            ::reqwest::Client::builder()
                .timeout(std::time::Duration::from_millis(50))
                .build()
                .unwrap()
                .get(format!("http://{address}/user@example.org"))
                .send()
        };
        let slow = transport(&get().await.unwrap_err());
        assert!(slow.contains("in time"), "{slow}");
        drop(listener);
        let refused = transport(&get().await.unwrap_err());
        assert!(refused.contains("cannot be reached ("), "{refused}");
        assert!(!format!("{slow}{refused}").contains("example.org"));
    }

    #[tokio::test]
    async fn a_failed_homeserver_call_says_why() {
        use wiremock::{Mock, MockServer, ResponseTemplate, matchers::any};
        for (code, body, word) in [
            (200, "<html>Back soon</html>", "not Matrix data"),
            (
                429,
                r#"{"errcode":"M_LIMIT_EXCEEDED","error":"x"}"#,
                "too many",
            ),
            (502, "<html>nginx</html>", "not available right now"),
            (504, "<html>nginx</html>", "check whether it did"),
            (503, "<html>nginx</html>", "not available right now"),
            (403, "<html>nginx</html>", "such as a proxy"),
            (
                500,
                r#"{"errcode":"M_UNKNOWN","error":"Internal server error"}"#,
                "check whether it did",
            ),
            (
                403,
                r#"{"errcode":"M_FORBIDDEN","error":"no"}"#,
                "M_FORBIDDEN",
            ),
            (
                401,
                r#"{"errcode":"M_UNKNOWN_TOKEN","error":"no"}"#,
                "M_UNKNOWN_TOKEN",
            ),
            (
                403,
                r#"{"errcode":"M_UNKNOWN","error":"No space left on device"}"#,
                "No space left on device",
            ),
        ] {
            let server = MockServer::start().await;
            Mock::given(any())
                .respond_with(ResponseTemplate::new(code).set_body_string(body))
                .mount(&server)
                .await;
            let client = matrix_sdk::Client::builder()
                .homeserver_url(server.uri())
                .server_versions([matrix_sdk::ruma::api::MatrixVersion::V1_11])
                .request_config(matrix_sdk::config::RequestConfig::new().retry_limit(TRIES))
                .build()
                .await
                .unwrap();
            let request = matrix_sdk::ruma::api::client::alias::get_alias::v3::Request::new(
                "#a:example.org".try_into().unwrap(),
            );
            let error = client.send(request).await.unwrap_err();
            assert!(server.received_requests().await.unwrap().len() <= TRIES);
            let message = failed("get_alias", error).message;
            assert!(message.contains(word), "{message}");
            assert!(!message.contains("nginx"), "{message}");
        }
    }

    #[tokio::test]
    async fn a_tool_that_takes_too_long_gives_an_answer() {
        let error = std::future::pending::<Result<(), _>>()
            .within(Duration::ZERO, Span::none())
            .await
            .unwrap_err();
        assert!(error.message.contains("check whether it did"), "{error:?}");
    }
}
