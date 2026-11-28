//! Independent, read-only consumer of the locally installed AirShield HTTP API.
//!
//! These observations are unverified external telemetry, not signed Genesis Mesh
//! evidence, authorization decisions, or attribution. No AirShield implementation
//! is included here. Credentials and responses must not be logged.

use chrono::{DateTime, Utc};
use reqwest::{Client, StatusCode, header::HeaderValue};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{fmt, time::Duration};

const ORIGIN: &str = "http://127.0.0.1:8000";
const MAX_BODY_BYTES: usize = 256 * 1024;
const MAX_INCIDENTS: usize = 25;
const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(3);
const SNAPSHOT_TIMEOUT: Duration = Duration::from_secs(10);

/// Only the display fields approved for Connect cross the native boundary.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Snapshot {
    pub observed_at: String,
    pub version: String,
    pub health: Health,
    pub incidents: Vec<Incident>,
    pub matched_count: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Health {
    pub state: String,
    pub connected: bool,
    pub operational_ready: bool,
    pub identity_verified: bool,
    pub known_nodes: u64,
    pub queue_depth: u64,
    pub telemetry_age_seconds: Option<f64>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Incident {
    pub key: String,
    pub protocol: String,
    pub title: String,
    pub severity: String,
    pub state: String,
    pub last_seen: Option<String>,
    pub occurrences: Option<u64>,
}

/// Static errors deliberately exclude transport errors, URLs, headers and bodies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidToken,
    Unavailable,
    Unauthorized,
    UnexpectedResponse,
    ResponseTooLarge,
    InvalidData,
    WrongService,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidToken => "The saved AirShield credential is invalid.",
            Self::Unavailable => "The local AirShield service did not respond in time.",
            Self::Unauthorized => "AirShield refused the saved credential.",
            Self::UnexpectedResponse => "AirShield returned an unexpected response.",
            Self::ResponseTooLarge => "AirShield returned more data than Connect can read.",
            Self::InvalidData => "AirShield returned invalid observation data.",
            Self::WrongService => "The local service did not identify itself as AirShield.",
        })
    }
}

impl std::error::Error for Error {}

/// Read one bounded observation from the fixed loopback service. The caller
/// obtains the credential from native storage; this API never discovers keys.
pub async fn read_snapshot(token: &str) -> Result<Snapshot, Error> {
    ApiClient::new(token)?.snapshot().await
}

struct ApiClient {
    client: Client,
    authorization: HeaderValue,
    #[cfg(test)]
    test_origin: Option<String>,
}

impl ApiClient {
    fn new(token: &str) -> Result<Self, Error> {
        if token.len() != 64
            || !token
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(Error::InvalidToken);
        }
        let mut authorization =
            HeaderValue::from_str(&format!("Bearer {token}")).map_err(|_| Error::InvalidToken)?;
        authorization.set_sensitive(true);
        // The workspace enables reqwest's rustls-no-provider feature. Supply a
        // provider for this client without installing or replacing a global one.
        // HTTPS is not an allowed origin; no external certificate roots are needed.
        let tls = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|_| Error::Unavailable)?
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
        let client = Client::builder()
            .tls_backend_preconfigured(tls)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .referer(false)
            .connect_timeout(Duration::from_secs(1))
            .read_timeout(Duration::from_secs(2))
            .timeout(REQUEST_TIMEOUT)
            .build()
            .map_err(|_| Error::Unavailable)?;
        Ok(Self {
            client,
            authorization,
            #[cfg(test)]
            test_origin: None,
        })
    }

    #[cfg(test)]
    fn at_test_port(token: &str, port: u16) -> Result<Self, Error> {
        let mut client = Self::new(token)?;
        client.test_origin = Some(format!("http://127.0.0.1:{port}"));
        Ok(client)
    }

    async fn snapshot(&self) -> Result<Snapshot, Error> {
        tokio::time::timeout(SNAPSHOT_TIMEOUT, self.collect())
            .await
            .map_err(|_| Error::Unavailable)?
    }

    async fn collect(&self) -> Result<Snapshot, Error> {
        let identity: Identity = self.get(Route::Identity).await?;
        if identity.service != "AirShield API" {
            return Err(Error::WrongService);
        }
        bounded_text(&identity.version, 128)?;
        let health = self.get::<RawHealth>(Route::Health).await?.validated()?;
        let incidents = self.get::<RawIncidents>(Route::Incidents).await?;
        let (incidents, matched_count) = incidents.validated()?;
        Ok(Snapshot {
            observed_at: Utc::now().to_rfc3339(),
            version: identity.version,
            health,
            incidents,
            matched_count,
        })
    }

    async fn get<T: DeserializeOwned>(&self, route: Route) -> Result<T, Error> {
        let origin = ORIGIN;
        #[cfg(test)]
        let origin = self.test_origin.as_deref().unwrap_or(origin);
        let mut response = self
            .client
            .get(format!("{origin}{}", route.path()))
            .header(reqwest::header::AUTHORIZATION, self.authorization.clone())
            .header(reqwest::header::ACCEPT, "application/json")
            .send()
            .await
            .map_err(|_| Error::Unavailable)?;
        match response.status() {
            StatusCode::OK => {}
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => return Err(Error::Unauthorized),
            _ => return Err(Error::UnexpectedResponse),
        }
        if response
            .content_length()
            .is_some_and(|length| length > MAX_BODY_BYTES as u64)
        {
            return Err(Error::ResponseTooLarge);
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| Error::UnexpectedResponse)?
        {
            if chunk.len() > MAX_BODY_BYTES - bytes.len() {
                return Err(Error::ResponseTooLarge);
            }
            bytes.extend_from_slice(&chunk);
        }
        serde_json::from_slice(&bytes).map_err(|_| Error::InvalidData)
    }
}

enum Route {
    Identity,
    Health,
    Incidents,
}

impl Route {
    fn path(&self) -> &'static str {
        match self {
            Self::Identity => "/",
            Self::Health => "/api/health",
            Self::Incidents => "/api/soc/incidents?limit=25",
        }
    }
}

#[derive(Deserialize)]
struct Identity {
    service: String,
    version: String,
}

#[derive(Deserialize)]
struct RawHealth {
    operational_state: String,
    connected: bool,
    operational_ready: bool,
    identity_verified: bool,
    known_nodes: u64,
    queue_depth: u64,
    session_telemetry_age_seconds: Option<f64>,
}

impl RawHealth {
    fn validated(self) -> Result<Health, Error> {
        bounded_text(&self.operational_state, 64)?;
        if self.known_nodes > MAX_SAFE_INTEGER
            || self.queue_depth > MAX_SAFE_INTEGER
            || self
                .session_telemetry_age_seconds
                .is_some_and(|age| !age.is_finite() || age < 0.0)
        {
            return Err(Error::InvalidData);
        }
        Ok(Health {
            state: self.operational_state,
            connected: self.connected,
            operational_ready: self.operational_ready,
            identity_verified: self.identity_verified,
            known_nodes: self.known_nodes,
            queue_depth: self.queue_depth,
            telemetry_age_seconds: self.session_telemetry_age_seconds,
        })
    }
}

#[derive(Deserialize)]
struct RawIncidents {
    items: Vec<RawIncident>,
    matched_count: u64,
}

impl RawIncidents {
    fn validated(self) -> Result<(Vec<Incident>, u64), Error> {
        if self.items.len() > MAX_INCIDENTS
            || self.matched_count < self.items.len() as u64
            || self.matched_count > MAX_SAFE_INTEGER
        {
            return Err(Error::InvalidData);
        }
        let incidents = self
            .items
            .into_iter()
            .map(RawIncident::validated)
            .collect::<Result<Vec<_>, _>>()?;
        let mut keys = std::collections::HashSet::new();
        if incidents.iter().any(|incident| !keys.insert(&incident.key)) {
            return Err(Error::InvalidData);
        }
        drop(keys);
        Ok((incidents, self.matched_count))
    }
}

#[derive(Clone, Deserialize)]
struct RawIncident {
    id: u64,
    incident_key: String,
    protocol: String,
    title: String,
    severity: String,
    state: String,
    last_seen: Option<String>,
    occurrences: Option<u64>,
}

impl RawIncident {
    fn validated(self) -> Result<Incident, Error> {
        if self.id == 0
            || self.id > MAX_SAFE_INTEGER
            || self
                .occurrences
                .is_some_and(|count| count > MAX_SAFE_INTEGER)
            || !matches!(self.protocol.as_str(), "lora" | "zwave")
            || self.incident_key != format!("{}:{}", self.protocol, self.id)
            || !matches!(
                self.state.as_str(),
                "open" | "acknowledged" | "resolved" | "observed"
            )
        {
            return Err(Error::InvalidData);
        }
        bounded_text(&self.title, 256)?;
        bounded_text(&self.severity, 32)?;
        if let Some(last_seen) = &self.last_seen {
            bounded_text(last_seen, 64)?;
            DateTime::parse_from_rfc3339(last_seen).map_err(|_| Error::InvalidData)?;
        }
        let severity = match self.severity.as_str() {
            "info" | "low" | "medium" | "high" | "critical" => self.severity,
            _ => "unknown".to_owned(),
        };
        Ok(Incident {
            key: self.incident_key,
            protocol: self.protocol,
            title: self.title,
            severity,
            state: self.state,
            last_seen: self.last_seen,
            occurrences: self.occurrences,
        })
    }
}

fn bounded_text(text: &str, max_bytes: usize) -> Result<(), Error> {
    if text.trim().is_empty() || text.len() > max_bytes || text.chars().any(char::is_control) {
        return Err(Error::InvalidData);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
        task::JoinHandle,
    };

    const TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn identity() -> Value {
        json!({"service":"AirShield API", "version":"fixture-1"})
    }

    fn health() -> Value {
        json!({
            "operational_state":"ready", "connected":true, "operational_ready":true,
            "identity_verified":true, "known_nodes":2, "queue_depth":0,
            "session_telemetry_age_seconds":1.25, "auth":"must-not-cross-boundary"
        })
    }

    fn incident() -> Value {
        json!({
            "id":7, "incident_key":"lora:7", "protocol":"lora", "title":"Example observation",
            "severity":"high", "state":"open", "last_seen":"2026-11-28T12:00:00Z",
            "occurrences":3, "raw_evidence":"must-not-cross-boundary"
        })
    }

    fn json_response(value: Value) -> Vec<u8> {
        let body = serde_json::to_vec(&value).unwrap();
        let mut response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        response.extend(body);
        response
    }

    // Every fixture uses a private test listener; no installed service or hardware.
    async fn serve(responses: Vec<Vec<u8>>) -> (ApiClient, JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let client = ApiClient::at_test_port(TOKEN, listener.local_addr().unwrap().port()).unwrap();
        let task = tokio::spawn(async move {
            let mut requests = Vec::new();
            for response in responses {
                let (mut stream, _) =
                    tokio::time::timeout(Duration::from_secs(5), listener.accept())
                        .await
                        .unwrap()
                        .unwrap();
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    assert!(
                        request.len() < 16 * 1024,
                        "Fixture request exceeded its bound"
                    );
                    let mut byte = [0];
                    stream.read_exact(&mut byte).await.unwrap();
                    request.push(byte[0]);
                }
                requests.push(String::from_utf8(request).unwrap());
                // Oversize refusal may close the stream while the fixture sends.
                let _ = stream.write_all(&response).await;
            }
            requests
        });
        (client, task)
    }

    #[tokio::test]
    async fn snapshot_uses_only_fixed_authenticated_gets_and_projects_display_fields() {
        let mut second = incident();
        second["protocol"] = json!("zwave");
        second["incident_key"] = json!("zwave:7");
        second["severity"] = json!("future-severity");
        second["state"] = json!("observed");
        second["last_seen"] = Value::Null;
        second["occurrences"] = Value::Null;
        let (client, task) = serve(vec![
            json_response(identity()),
            json_response(health()),
            json_response(json!({
                "items":[incident(), second], "matched_count":11,
                "counts":[], "zwave_home_id":123, "auth":"must-not-cross-boundary"
            })),
        ])
        .await;
        assert!(client.authorization.is_sensitive());
        let snapshot = client.snapshot().await.unwrap();
        assert!(DateTime::parse_from_rfc3339(&snapshot.observed_at).is_ok());
        assert_eq!(snapshot.version, "fixture-1");
        assert_eq!(snapshot.health.state, "ready");
        assert_eq!(snapshot.health.telemetry_age_seconds, Some(1.25));
        assert_eq!(snapshot.matched_count, 11);
        assert_eq!(snapshot.incidents[0].key, "lora:7");
        assert_eq!(snapshot.incidents[1].severity, "unknown");
        assert_eq!(snapshot.incidents[1].occurrences, None);
        let output = serde_json::to_value(snapshot).unwrap();
        assert_eq!(output.as_object().unwrap().len(), 5);
        assert_eq!(output["health"].as_object().unwrap().len(), 7);
        assert_eq!(output["incidents"][0].as_object().unwrap().len(), 7);
        assert!(!output.to_string().contains("must-not-cross-boundary"));
        assert!(output["incidents"][0].get("id").is_none());
        let requests = task.await.unwrap();
        assert_eq!(requests.len(), 3);
        for (request, path) in
            requests
                .iter()
                .zip(["/", "/api/health", "/api/soc/incidents?limit=25"])
        {
            assert!(request.starts_with(&format!("GET {path} HTTP/1.1\r\n")));
            assert!(request.lines().any(|line| {
                line.split_once(':').is_some_and(|(name, value)| {
                    name.eq_ignore_ascii_case("authorization")
                        && value.trim() == format!("Bearer {TOKEN}")
                })
            }));
        }
    }

    #[test]
    fn credentials_are_strict_and_errors_never_include_credentials_or_transport_details() {
        for token in [
            "".to_owned(),
            "a".repeat(63),
            "a".repeat(65),
            "A".repeat(64),
            "g".repeat(64),
            format!("{}\n", "a".repeat(63)),
        ] {
            assert!(matches!(ApiClient::new(&token), Err(Error::InvalidToken)));
        }
        for error in [
            Error::InvalidToken,
            Error::Unavailable,
            Error::Unauthorized,
            Error::UnexpectedResponse,
            Error::ResponseTooLarge,
            Error::InvalidData,
            Error::WrongService,
        ] {
            let display = format!("{error} {error:?}");
            assert!(!display.contains(TOKEN));
            assert!(!display.contains("http://"));
            assert!(!display.contains("Authorization"));
            assert!(std::error::Error::source(&error).is_none());
        }
    }

    #[tokio::test]
    async fn redirect_is_refused_without_contacting_its_destination() {
        let destination = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let response = format!(
            "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{}/leak\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            destination.local_addr().unwrap().port()
        ).into_bytes();
        let (client, task) = serve(vec![response]).await;
        assert_eq!(client.snapshot().await, Err(Error::UnexpectedResponse));
        assert_eq!(task.await.unwrap().len(), 1);
        assert!(
            tokio::time::timeout(Duration::from_millis(100), destination.accept())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn wrong_identity_stops_before_reading_health_or_incidents() {
        let (client, task) = serve(vec![json_response(
            json!({"service":"Other API", "version":"1"}),
        )])
        .await;
        assert_eq!(client.snapshot().await, Err(Error::WrongService));
        assert_eq!(task.await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn unauthorized_and_malformed_responses_are_sanitized() {
        let body = "secret-looking-body-and-header";
        let unauthorized = format!(
            "HTTP/1.1 401 Unauthorized\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .into_bytes();
        let malformed =
            b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nConnection: close\r\n\r\n{".to_vec();
        for (response, expected) in [
            (unauthorized, Error::Unauthorized),
            (malformed, Error::InvalidData),
        ] {
            let (client, task) = serve(vec![response]).await;
            let error = client.snapshot().await.unwrap_err();
            assert_eq!(error, expected);
            assert!(!error.to_string().contains(body));
            task.await.unwrap();
        }
    }

    #[tokio::test]
    async fn body_limits_cover_content_length_and_chunked_streams_and_truncation() {
        let oversized_length = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            MAX_BODY_BYTES + 1
        )
        .into_bytes();
        let mut oversized_chunked = format!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n",
            MAX_BODY_BYTES + 1
        )
        .into_bytes();
        oversized_chunked.extend(vec![b' '; MAX_BODY_BYTES + 1]);
        oversized_chunked.extend_from_slice(b"\r\n0\r\n\r\n");
        let truncated =
            b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\n{}".to_vec();
        for (response, expected) in [
            (oversized_length, Error::ResponseTooLarge),
            (oversized_chunked, Error::ResponseTooLarge),
            (truncated, Error::UnexpectedResponse),
        ] {
            let (client, task) = serve(vec![response]).await;
            assert_eq!(client.snapshot().await, Err(expected));
            task.await.unwrap();
        }
    }

    #[test]
    fn malformed_health_and_nonfinite_or_negative_ages_are_refused() {
        for (field, value) in [
            ("known_nodes", json!(-1)),
            ("queue_depth", json!(1.5)),
            ("connected", json!("true")),
            ("session_telemetry_age_seconds", json!("NaN")),
        ] {
            let mut raw = health();
            raw[field] = value;
            assert!(serde_json::from_value::<RawHealth>(raw).is_err());
        }
        for age in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -1.0] {
            let mut raw: RawHealth = serde_json::from_value(health()).unwrap();
            raw.session_telemetry_age_seconds = Some(age);
            assert_eq!(raw.validated(), Err(Error::InvalidData));
        }
        for state in ["".to_owned(), "x".repeat(65), "ready\nforged".to_owned()] {
            let mut raw: RawHealth = serde_json::from_value(health()).unwrap();
            raw.operational_state = state;
            assert_eq!(raw.validated(), Err(Error::InvalidData));
        }
    }

    #[test]
    fn incident_validation_checks_identity_enums_counts_bounds_and_timestamps() {
        for (field, value) in [
            ("id", json!(0)),
            ("id", json!(-1)),
            ("id", json!(1.5)),
            ("incident_key", json!("lora:8")),
            ("protocol", json!("other")),
            ("state", json!("unknown")),
            ("occurrences", json!(-1)),
            ("last_seen", json!("yesterday")),
            ("last_seen", json!("2026-13-99T12:00:00Z")),
            ("title", json!("")),
            ("title", json!("x".repeat(257))),
            ("title", json!("example\u{0000}hidden")),
            ("severity", json!("high\ncritical")),
            ("severity", json!("x".repeat(33))),
        ] {
            let mut item = incident();
            item[field] = value;
            let result = serde_json::from_value::<RawIncident>(item)
                .map_err(|_| Error::InvalidData)
                .and_then(RawIncident::validated);
            assert_eq!(result, Err(Error::InvalidData), "Invalid field: {field}");
        }
        for value in [
            json!({"items":[incident()], "matched_count":-1}),
            json!({"items":[incident()], "matched_count":0}),
            json!({"items":[incident(), incident()], "matched_count":2}),
            json!({"items":vec![incident(); 26], "matched_count":26}),
        ] {
            assert!(
                serde_json::from_value::<RawIncidents>(value)
                    .map_err(|_| Error::InvalidData)
                    .and_then(RawIncidents::validated)
                    .is_err()
            );
        }
    }

    #[test]
    fn exported_counts_and_numeric_incident_ids_stay_exact_in_javascript() {
        for field in ["known_nodes", "queue_depth"] {
            for (count, accepted) in [(MAX_SAFE_INTEGER, true), (MAX_SAFE_INTEGER + 1, false)] {
                let mut raw = health();
                raw[field] = json!(count);
                let result = serde_json::from_value::<RawHealth>(raw)
                    .unwrap()
                    .validated();
                assert_eq!(result.is_ok(), accepted, "Health field: {field}");
            }
        }
        for (count, accepted) in [(MAX_SAFE_INTEGER, true), (MAX_SAFE_INTEGER + 1, false)] {
            let raw = json!({"items":[], "matched_count":count});
            assert_eq!(
                serde_json::from_value::<RawIncidents>(raw)
                    .unwrap()
                    .validated()
                    .is_ok(),
                accepted
            );
            for field in ["id", "occurrences"] {
                let mut raw = incident();
                raw[field] = json!(count);
                if field == "id" {
                    raw["incident_key"] = json!(format!("lora:{count}"));
                }
                let result = serde_json::from_value::<RawIncident>(raw)
                    .unwrap()
                    .validated();
                assert_eq!(result.is_ok(), accepted, "Incident field: {field}");
            }
        }
    }
}
