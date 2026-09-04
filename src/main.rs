//! Naru — a multi-tenant TLS-terminating edge.
//!
//! It terminates TLS, resolves a host and path to an upstream, and forwards.
//! The routing table is loaded from Supabase, and the last valid table keeps
//! serving when an update fails.
//!
//! Edges are active-active. Issuance is coordinated across them; see [`acme`].

/// Per-stream QUIC receive window. Larger than the HTTP/2 window because a
/// QUIC stream carries a whole request and cannot be re-windowed as cheaply.
#[cfg(feature = "h3")]
const QUIC_STREAM_RECEIVE_WINDOW: u32 = 256 * 1024;
/// Per-connection QUIC receive window, and the number that actually bounds
/// memory: whatever the stream ceiling is, all streams share this.
#[cfg(feature = "h3")]
const QUIC_RECEIVE_WINDOW: u32 = 1024 * 1024;
/// Outbound buffering per connection, against quinn's default of 10 MB.
#[cfg(feature = "h3")]
const QUIC_SEND_WINDOW: u64 = 1024 * 1024;

mod acme;
mod canonical;
mod certs;
mod config;
#[cfg(test)]
mod contract;
mod control;
mod listen;
mod metrics;
mod mgmt;
mod pgo_train;
mod proxy;
mod request;
mod route;
mod serve;
mod supabase;

use acme::activate::Activator;
use acme::ca::Directory;
use acme::store::{AcmeStore, SupabaseStore};
use config::Config;
use control::Control;
use route::RouteStore;
use serve::Engine;
use std::fmt::Write as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::sync::watch;
use tracing::Event;
use tracing::Subscriber;
use tracing::field::{Field, Visit};
use tracing::{info, warn};
use tracing_subscriber::fmt::FmtContext;
use tracing_subscriber::fmt::format::{FormatEvent, FormatFields, Writer};
use tracing_subscriber::fmt::time::FormatTime;
use tracing_subscriber::registry::LookupSpan;

/// Render an error with its full cause chain.
///
/// `Display` on an `anyhow::Error` shows only the outermost context, so a log
/// line reads "issuance failed: finalize" and drops the reason. Every operator-
/// facing error goes through this instead.
pub fn chain(error: &anyhow::Error) -> String {
    format!("{error:#}")
}

/// Unix seconds, saturating to zero before the epoch.
pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// JSON event rendering without an intermediate map or string per field.
///
/// There are no tracing spans in the serving process, so the default JSON
/// layer's span storage only paid for machinery that never appeared in an
/// event. The keys and value types remain the same as its span-free output.
struct StreamingJson<T>(T);

/// The stock timer routes seven integers through the general formatting
/// machinery on every event; access logs need the same bytes, not that adapter.
#[derive(Clone, Copy)]
struct DirectSystemTime;

impl FormatTime for DirectSystemTime {
    fn format_time(&self, writer: &mut Writer<'_>) -> std::fmt::Result {
        write_system_time(writer, std::time::SystemTime::now())
    }
}

impl<S, N, T> FormatEvent<S, N> for StreamingJson<T>
where
    S: Subscriber + for<'lookup> LookupSpan<'lookup>,
    N: for<'writer> FormatFields<'writer> + 'static,
    T: FormatTime,
{
    fn format_event(
        &self,
        context: &FmtContext<'_, S, N>,
        mut writer: Writer<'_>,
        event: &Event<'_>,
    ) -> std::fmt::Result {
        // Access events are not in spans. Preserve the stock representation for
        // any future span-aware diagnostics without making every access event
        // pay for span serialization that has nothing to serialize.
        if context.lookup_current().is_some() {
            return tracing_subscriber::fmt::format()
                .json()
                .format_event(context, writer, event);
        }
        writer.write_str("{\"timestamp\":\"")?;
        self.0.format_time(&mut writer)?;
        writer.write_str("\",\"level\":\"")?;
        writer.write_str(event.metadata().level().as_str())?;
        writer.write_str("\",\"fields\":{")?;
        let mut fields = StreamingJsonFields::new(&mut writer);
        event.record(&mut fields);
        fields.finish()?;
        writer.write_str("},\"target\":")?;
        write_json_string(&mut writer, event.metadata().target())?;
        writer.write_str("}\n")
    }
}

struct StreamingJsonFields<'a, 'writer> {
    writer: &'a mut Writer<'writer>,
    first: bool,
    result: std::fmt::Result,
}

impl<'a, 'writer> StreamingJsonFields<'a, 'writer> {
    fn new(writer: &'a mut Writer<'writer>) -> Self {
        Self {
            writer,
            first: true,
            result: Ok(()),
        }
    }

    fn begin(&mut self, field: &Field) -> bool {
        if self.result.is_err() {
            return false;
        }
        let name = field.name().strip_prefix("r#").unwrap_or(field.name());
        self.result = (|| {
            if !self.first {
                self.writer.write_char(',')?;
            }
            self.first = false;
            write_json_string(self.writer, name)?;
            self.writer.write_char(':')
        })();
        self.result.is_ok()
    }

    fn finish(self) -> std::fmt::Result {
        self.result
    }
}

impl Visit for StreamingJsonFields<'_, '_> {
    fn record_f64(&mut self, field: &Field, value: f64) {
        if self.begin(field) {
            self.result = if value.is_finite() {
                write!(self.writer, "{value}")
            } else {
                self.writer.write_str("null")
            };
        }
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        if self.begin(field) {
            self.result = write_i64(self.writer, value);
        }
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        if self.begin(field) {
            self.result = write_u64(self.writer, value);
        }
    }

    fn record_i128(&mut self, field: &Field, value: i128) {
        if self.begin(field) {
            self.result = write_i128(self.writer, value);
        }
    }

    fn record_u128(&mut self, field: &Field, value: u128) {
        if self.begin(field) {
            self.result = write_u128(self.writer, value);
        }
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        if self.begin(field) {
            self.result = self.writer.write_str(if value { "true" } else { "false" });
        }
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        if self.begin(field) {
            self.result = write_json_string(self.writer, value);
        }
    }

    fn record_bytes(&mut self, field: &Field, value: &[u8]) {
        if !self.begin(field) {
            return;
        }
        self.result = self.writer.write_str("\"[");
        for (index, byte) in value.iter().enumerate() {
            if self.result.is_err() {
                return;
            }
            if index != 0 {
                self.result = self.writer.write_char(' ');
            }
            if self.result.is_ok() {
                self.result = write!(self.writer, "{byte:02x}");
            }
        }
        if self.result.is_ok() {
            self.result = self.writer.write_str("]\"");
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        if !self.begin(field) {
            return;
        }
        self.result = self.writer.write_char('"');
        if self.result.is_ok() {
            self.result = write!(&mut JsonEscape(self.writer), "{value:?}");
        }
        if self.result.is_ok() {
            self.result = self.writer.write_char('"');
        }
    }
}

struct JsonEscape<'a, 'writer>(&'a mut Writer<'writer>);

impl std::fmt::Write for JsonEscape<'_, '_> {
    fn write_str(&mut self, value: &str) -> std::fmt::Result {
        write_json_content(self.0, value)
    }
}

fn write_json_string(writer: &mut impl std::fmt::Write, value: &str) -> std::fmt::Result {
    writer.write_char('"')?;
    write_json_content(writer, value)?;
    writer.write_char('"')
}

fn write_json_content(writer: &mut impl std::fmt::Write, value: &str) -> std::fmt::Result {
    let mut remaining = value;
    while let Some(index) = next_json_escape(remaining.as_bytes()) {
        writer.write_str(&remaining[..index])?;
        let byte = remaining.as_bytes()[index];
        let escape = match byte {
            b'"' => Some("\\\""),
            b'\\' => Some("\\\\"),
            0x08 => Some("\\b"),
            0x0c => Some("\\f"),
            b'\n' => Some("\\n"),
            b'\r' => Some("\\r"),
            b'\t' => Some("\\t"),
            _ => None,
        };
        if let Some(escape) = escape {
            writer.write_str(escape)?;
        } else {
            const HEX: &[u8; 16] = b"0123456789abcdef";
            writer.write_str("\\u00")?;
            writer.write_char(char::from(HEX[usize::from(byte >> 4)]))?;
            writer.write_char(char::from(HEX[usize::from(byte & 0x0f)]))?;
        }
        remaining = &remaining[index + 1..];
    }
    writer.write_str(remaining)
}

fn next_json_escape(bytes: &[u8]) -> Option<usize> {
    #[inline]
    fn needs_escape(byte: u8) -> bool {
        byte <= 0x1f || byte == b'"' || byte == b'\\'
    }

    const BLOCK: usize = 16;
    let (blocks, remainder) = bytes.as_chunks::<BLOCK>();
    let mut offset = 0;
    for block in blocks {
        if let Some(index) = block.iter().position(|byte| needs_escape(*byte)) {
            return Some(offset + index);
        }
        offset += BLOCK;
    }
    remainder
        .iter()
        .position(|byte| needs_escape(*byte))
        .map(|index| offset + index)
}

fn write_system_time(
    writer: &mut impl std::fmt::Write,
    timestamp: std::time::SystemTime,
) -> std::fmt::Result {
    let (seconds, nanos) = match timestamp.duration_since(std::time::UNIX_EPOCH) {
        Ok(duration) => {
            debug_assert!(duration.as_secs() <= i64::MAX as u64);
            (duration.as_secs() as i64, duration.subsec_nanos())
        }
        Err(error) => {
            let duration = error.duration();
            debug_assert!(duration.as_secs() <= i64::MAX as u64);
            let seconds = duration.as_secs() as i64;
            if duration.subsec_nanos() == 0 {
                (-seconds, 0)
            } else {
                (-seconds - 1, 1_000_000_000 - duration.subsec_nanos())
            }
        }
    };

    const LEAP_EPOCH: i64 = 946_684_800 + 86_400 * (31 + 29);
    const DAYS_PER_400_YEARS: i32 = 365 * 400 + 97;
    const DAYS_PER_100_YEARS: i32 = 365 * 100 + 24;
    const DAYS_PER_4_YEARS: i32 = 365 * 4 + 1;
    const DAYS_IN_MONTH: [i8; 12] = [31, 30, 31, 30, 31, 31, 30, 31, 30, 31, 31, 29];

    let mut days = seconds / 86_400 - LEAP_EPOCH / 86_400;
    let mut seconds_in_day = (seconds % 86_400) as i32;
    if seconds_in_day < 0 {
        seconds_in_day += 86_400;
        days -= 1;
    }

    let mut four_centuries = (days / i64::from(DAYS_PER_400_YEARS)) as i32;
    let mut remaining_days = (days % i64::from(DAYS_PER_400_YEARS)) as i32;
    if remaining_days < 0 {
        remaining_days += DAYS_PER_400_YEARS;
        four_centuries -= 1;
    }
    let mut centuries = remaining_days / DAYS_PER_100_YEARS;
    if centuries == 4 {
        centuries -= 1;
    }
    remaining_days -= centuries * DAYS_PER_100_YEARS;
    let mut four_years = remaining_days / DAYS_PER_4_YEARS;
    if four_years == 25 {
        four_years -= 1;
    }
    remaining_days -= four_years * DAYS_PER_4_YEARS;
    let mut years = remaining_days / 365;
    if years == 4 {
        years -= 1;
    }
    remaining_days -= years * 365;

    let mut year = i64::from(years)
        + 4 * i64::from(four_years)
        + 100 * i64::from(centuries)
        + 400 * i64::from(four_centuries);
    let mut month = 0_i32;
    while i32::from(DAYS_IN_MONTH[month as usize]) <= remaining_days {
        remaining_days -= i32::from(DAYS_IN_MONTH[month as usize]);
        month += 1;
    }
    if month >= 10 {
        month -= 12;
        year += 1;
    }
    year += 2000;

    if year > 9999 {
        writer.write_char('+')?;
        write_u64(writer, year as u64)?;
    } else if year < 0 {
        writer.write_char('-')?;
        write_padded_u64(writer, year.unsigned_abs(), 4)?;
    } else {
        write_padded_u64(writer, year as u64, 4)?;
    }
    writer.write_char('-')?;
    write_padded_u64(writer, (month + 3) as u64, 2)?;
    writer.write_char('-')?;
    write_padded_u64(writer, (remaining_days + 1) as u64, 2)?;
    writer.write_char('T')?;
    write_padded_u64(writer, (seconds_in_day / 3600) as u64, 2)?;
    writer.write_char(':')?;
    write_padded_u64(writer, (seconds_in_day / 60 % 60) as u64, 2)?;
    writer.write_char(':')?;
    write_padded_u64(writer, (seconds_in_day % 60) as u64, 2)?;
    writer.write_char('.')?;
    write_padded_u64(writer, u64::from(nanos / 1_000), 6)?;
    writer.write_char('Z')
}

fn write_padded_u64(
    writer: &mut impl std::fmt::Write,
    mut value: u64,
    width: usize,
) -> std::fmt::Result {
    let mut digits = [b'0'; 20];
    let mut start = digits.len();
    loop {
        start -= 1;
        digits[start] = b'0' + (value % 10) as u8;
        value /= 10;
        if value == 0 {
            break;
        }
    }
    start = start.min(digits.len() - width);
    writer.write_str(
        std::str::from_utf8(&digits[start..]).expect("the decimal buffer contains only ASCII"),
    )
}

fn write_u128(writer: &mut impl std::fmt::Write, mut value: u128) -> std::fmt::Result {
    if value == 0 {
        return writer.write_char('0');
    }
    let mut digits = [0_u8; 39];
    let mut start = digits.len();
    while value != 0 {
        start -= 1;
        digits[start] = b'0' + (value % 10) as u8;
        value /= 10;
    }
    writer.write_str(
        std::str::from_utf8(&digits[start..]).expect("the decimal buffer contains only ASCII"),
    )
}

fn write_u64(writer: &mut impl std::fmt::Write, mut value: u64) -> std::fmt::Result {
    if value == 0 {
        return writer.write_char('0');
    }
    let mut digits = [0_u8; 20];
    let mut start = digits.len();
    while value != 0 {
        start -= 1;
        digits[start] = b'0' + (value % 10) as u8;
        value /= 10;
    }
    writer.write_str(
        std::str::from_utf8(&digits[start..]).expect("the decimal buffer contains only ASCII"),
    )
}

fn write_i64(writer: &mut impl std::fmt::Write, value: i64) -> std::fmt::Result {
    if value < 0 {
        writer.write_char('-')?;
    }
    write_u64(writer, value.unsigned_abs())
}

fn write_i128(writer: &mut impl std::fmt::Write, value: i128) -> std::fmt::Result {
    if value < 0 {
        writer.write_char('-')?;
    }
    write_u128(writer, value.unsigned_abs())
}

/// Preserve the appender's bounded, lossy queue while allowing access lines to
/// accumulate into useful batches. The appender flushes whenever its queue is
/// momentarily empty; delaying only the first write after that flush prevents
/// the worker from sleeping and being woken again for each nearby request.
struct CoalescingWriter<W> {
    inner: W,
    delay: std::time::Duration,
    start_of_batch: bool,
}

impl<W> CoalescingWriter<W> {
    fn new(inner: W, delay: std::time::Duration) -> Self {
        Self {
            inner,
            delay,
            start_of_batch: true,
        }
    }
}

impl<W: std::io::Write> std::io::Write for CoalescingWriter<W> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if self.start_of_batch {
            std::thread::sleep(self.delay);
            self.start_of_batch = false;
        }
        self.inner.write(bytes)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()?;
        self.start_of_batch = true;
        Ok(())
    }
}

pub(crate) fn apply_header_mutations(
    headers: &mut http::HeaderMap,
    mutations: &route::HeaderMutations,
) {
    for (name, value) in mutations {
        match value {
            Some(value) => {
                headers.insert(name.clone(), value.clone());
            }
            None => {
                headers.remove(name);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn header_mutations_set_and_remove() {
        let mut headers = http::HeaderMap::new();
        headers.insert("x-remove", "old".parse().unwrap());
        super::apply_header_mutations(
            &mut headers,
            &vec![
                ("x-remove".parse().unwrap(), None),
                ("x-set".parse().unwrap(), Some("new".parse().unwrap())),
            ],
        );
        assert!(!headers.contains_key("x-remove"));
        assert_eq!(headers["x-set"], "new");
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // The training and release binaries must have identical profile hashes.
    if std::env::var_os("NARU_PGO_ROLE").is_some() {
        return pgo_train::run().await;
    }
    // Keep blocking writes off serving tasks. A slow sink may drop access lines
    // rather than apply backpressure to tenant traffic.
    let stdout = CoalescingWriter::new(std::io::stdout(), std::time::Duration::from_millis(10));
    let (writer, _log_writer) = tracing_appender::non_blocking(stdout);
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .fmt_fields(tracing_subscriber::fmt::format::JsonFields::new())
        .event_format(StreamingJson(DirectSystemTime))
        .with_writer(writer)
        .init();

    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .map_err(|_| anyhow::anyhow!("could not install the rustls crypto provider"))?;

    let cfg = Config::from_env()?;
    cfg.validate()?;
    info!(edge_id = %cfg.edge_id, "starting Naru");

    // Every connection costs at least one descriptor, and the connection
    // ceiling defaults to 10,000 — an order of magnitude above the 1024 soft
    // limit a login shell hands down. The hard limit is what the operator
    // actually granted; the soft one is only where it starts.
    match raise_descriptor_limit() {
        Ok(limit) => {
            if limit < cfg.connection_limits.max_connections {
                warn!(
                    descriptors = limit,
                    max_connections = cfg.connection_limits.max_connections,
                    "the descriptor limit is below the connection limit; connections will be \
                     refused before that limit is reached"
                );
            }
        }
        Err(error) => warn!(%error, "could not raise the descriptor limit"),
    }

    let routes = Arc::new(RouteStore::new());
    let ready = Arc::new(AtomicBool::new(false));

    let client = match cfg.supabase_url.clone() {
        Some(url) => Some(
            supabase::Client::connect(supabase::Config {
                url,
                publishable_key: cfg.supabase_publishable_key.clone().unwrap_or_default(),
                email: cfg.auth_email.clone(),
                password: cfg.auth_password.clone(),
                session_path: Some(cfg.auth_session_path.clone()),
            })
            .await?,
        ),
        None => {
            warn!(
                "NARU_SUPABASE_URL is not set; serving an empty routing table (development only)"
            );
            ready.store(true, Ordering::SeqCst);
            None
        }
    };

    // Issuance needs Supabase to persist and coordinate its state.
    let acme_store: Option<Arc<dyn AcmeStore>> = match (&client, &cfg.acme_directory_url) {
        (Some(client), Some(_)) => Some(Arc::new(SupabaseStore::new(client.clone()))),
        _ => None,
    };

    // Only advertised when HTTP/3 is actually being answered, on the port the
    // TLS listener uses — a client that acts on this and finds nothing has paid
    // a round trip for the privilege.
    #[cfg(feature = "h3")]
    let alt_svc = cfg
        .h3
        .then(|| cfg.https_addr.rsplit(':').next().unwrap_or("443"))
        .and_then(|port| http::HeaderValue::from_str(&format!("h3=\":{port}\"; ma=86400")).ok());
    // A build without the transport advertises nothing, whatever the runtime
    // flag says — and `Config::validate` refuses to start if it says yes.
    #[cfg(not(feature = "h3"))]
    let alt_svc: Option<http::HeaderValue> = None;

    // One set of challenge answers, shared by everything that has to serve one:
    // the request path for HTTP-01, the resolver for TLS-ALPN-01, and the
    // issuance loop that refreshes both.
    let challenges = acme::ChallengeAnswers::new();

    let engine = Engine::new(
        Arc::clone(&routes),
        cfg.request_limits,
        cfg.max_body_bytes,
        alt_svc,
        Arc::clone(&challenges),
    );

    // Readiness means a routing table has loaded from Supabase.
    if let Some(client) = &client {
        let control = Arc::new(Control::new(
            client.clone(),
            Arc::clone(&routes),
            Arc::clone(&engine.metrics),
            cfg.internal_upstreams.clone(),
        ));
        match control.sync().await {
            Ok(count) => {
                ready.store(true, Ordering::SeqCst);
                engine.metrics.record_route_sync();
                info!(routes = count, "initial routing table loaded");
            }
            Err(error) => warn!(%error, "initial route sync failed; starting unready"),
        }
        let ready = Arc::clone(&ready);
        let metrics = Arc::clone(&engine.metrics);
        let interval = cfg.sync_interval;
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(interval).await;
                match control.sync().await {
                    Ok(count) => {
                        ready.store(true, Ordering::SeqCst);
                        metrics.record_route_sync();
                        tracing::debug!(routes = count, "routing table refreshed");
                    }
                    Err(error) => warn!(%error, "route sync failed; serving the last known table"),
                }
            }
        });
    }

    install_panic_hook(Arc::clone(&engine.metrics));

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut listeners = Vec::new();

    // Built before the management listener so certificate expiry is reportable
    // from the first scrape, whether or not issuance ever populates it.
    let resolver = certs::DynamicCertResolver::new(Arc::clone(&challenges));

    let (mgmt_listener, mgmt_addr) = listen::bind(&cfg.mgmt_addr).await?;
    info!(addr = %mgmt_addr, "management listener");
    listeners.push(tokio::spawn(mgmt::serve(
        Arc::new(mgmt::Health {
            ready: Arc::clone(&ready),
            routes: Arc::clone(&routes),
            metrics: Arc::clone(&engine.metrics),
            resolver: Arc::clone(&resolver),
            certs_required: acme_store.is_some(),
            shutdown: shutdown_rx.clone(),
        }),
        mgmt_listener,
        shutdown_rx.clone(),
    )));

    if !cfg.http_addr.is_empty() {
        let (listener, addr) = listen::bind(&cfg.http_addr).await?;
        info!(addr = %addr, "plaintext listener (http-01 and redirects)");
        listeners.push(tokio::spawn(listen::serve_plaintext(
            Arc::clone(&engine),
            listener,
            cfg.connection_limits,
            shutdown_rx.clone(),
        )));
    }

    // The listener opens with no certificates at all. Every handshake is
    // refused until issuance activates one, and starts succeeding the moment it
    // does, with no restart — the socket is not what waits on the CA.
    if !cfg.https_addr.is_empty() {
        if acme_store.is_none() {
            warn!(
                "NARU_HTTPS_ADDR is set but issuance is not configured; every handshake will be refused"
            );
        }
        let acceptor =
            tokio_rustls::TlsAcceptor::from(Arc::new(certs::server_config(Arc::clone(&resolver))));
        let (listener, addr) = listen::bind(&cfg.https_addr).await?;
        info!(addr = %addr, "tls listener (h2 + http/1.1)");
        listeners.push(tokio::spawn(listen::serve_tls(
            Arc::clone(&engine),
            listener,
            acceptor,
            cfg.connection_limits,
            shutdown_rx.clone(),
        )));

        // Nested, and on the address the TCP listener resolved to rather than
        // the configured string: `NARU_HTTPS_ADDR` may name a host, which binds
        // over TCP and does not parse as a `SocketAddr`. HTTP/3 announced on a
        // port nothing answers on is worse than no HTTP/3.
        #[cfg(feature = "h3")]
        if cfg.h3 {
            let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(
                certs::quic_server_config(Arc::clone(&resolver)),
            )
            .map_err(|error| anyhow::anyhow!("quic tls configuration: {error}"))?;
            // Concurrent requests per connection is an operator's setting, not
            // quinn's default: without this the TLS listener honours it and the
            // QUIC one quietly does not.
            let mut transport = quinn::TransportConfig::default();
            transport.max_concurrent_bidi_streams(cfg.connection_limits.max_streams.into());
            // quinn documents its own worst case as streams x stream window,
            // and its defaults make that 100 x 1,250,000 — 125 MB behind a
            // single connection, an eighth of this edge's memory, with the
            // connection window left at VarInt::MAX so nothing caps the sum.
            // The connection window is the real bound; the stream window only
            // decides how much of it one stream may take.
            transport.stream_receive_window(QUIC_STREAM_RECEIVE_WINDOW.into());
            transport.receive_window(QUIC_RECEIVE_WINDOW.into());
            transport.send_window(QUIC_SEND_WINDOW);
            let mut server = quinn::ServerConfig::with_crypto(Arc::new(crypto));
            server.transport_config(Arc::new(transport));
            let endpoint = quinn::Endpoint::server(server, addr)?;
            // Named for what it is. A balancer that is not connection-ID aware
            // sends a migrated client's packets to a different edge, which has
            // no such connection and drops them; the client stalls until it
            // falls back. Nothing in this deployment configures QUIC-LB.
            tracing::warn!(
                "http/3 is experimental: enabled by NARU_EXPERIMENTAL_H3, and \
                 unsafe behind a load balancer that is not connection-ID aware"
            );
            info!(addr = %addr, "quic listener (h3, udp)");
            listeners.push(tokio::spawn(listen::serve_h3(
                Arc::clone(&engine),
                endpoint,
                cfg.connection_limits,
                shutdown_rx.clone(),
            )));
        }
    }

    if let (Some(store), Some(directory)) = (acme_store, cfg.acme_directory_url.clone()) {
        let identity = Arc::new(acme::identity::load_or_create(
            &cfg.edge_id,
            &cfg.identity_key_path,
        )?);
        info!(public_key = %hex::encode(&identity.public_key), "edge identity ready");

        info!(%directory, "issuance enabled");
        tokio::spawn(acme::control::run(
            store,
            identity,
            Arc::new(Activator::new(Arc::clone(&resolver))),
            Arc::clone(&challenges),
            Arc::clone(&engine.metrics),
            acme::control::Settings {
                directory: Directory {
                    url: directory,
                    ca_bundle_path: cfg.acme_ca_bundle_path.clone(),
                    profile: cfg.acme_profile.clone(),
                    preferred_chain_root_common_name: cfg
                        .acme_preferred_chain_root_common_name
                        .clone(),
                },
                edge_id: cfg.edge_id.clone(),
                lease_ttl_secs: cfg.lease_ttl_secs,
                contact: cfg.acme_contact.clone(),
                eab: cfg.acme_eab_kid.clone().zip(cfg.acme_eab_hmac_key.clone()),
                agree_tos: cfg.acme_agree_tos,
                renewal_window_secs: cfg.acme_renewal_window_secs,
            },
        ));
    }

    shutdown_signal().await;
    info!("shutdown signal received; draining");
    // Fail readiness first so the balancer stops sending new connections, then
    // drain. The delay is its health-check interval.
    ready.store(false, Ordering::SeqCst);
    tokio::time::sleep(cfg.drain_delay).await;
    let _ = shutdown_tx.send(true);
    if tokio::time::timeout(
        cfg.shutdown_timeout,
        futures_util::future::join_all(listeners),
    )
    .await
    .is_err()
    {
        warn!("listener drain timed out");
    }
    info!("shutdown complete");
    Ok(())
}

/// Raise the descriptor soft limit to the hard limit, and report where it
/// landed.
///
/// Nothing here chooses a number: the hard limit is the operator's decision,
/// and the soft limit below it is a default that predates any of this.
fn raise_descriptor_limit() -> std::io::Result<u64> {
    // SAFETY: both calls write only through the pointer they are given, which
    // is a live local for the duration of the call.
    unsafe {
        let mut limit = std::mem::zeroed::<libc::rlimit>();
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        if limit.rlim_cur < limit.rlim_max {
            limit.rlim_cur = limit.rlim_max;
            if libc::setrlimit(libc::RLIMIT_NOFILE, &limit) != 0 {
                return Err(std::io::Error::last_os_error());
            }
        }
        Ok(limit.rlim_cur as u64)
    }
}

/// Send panics to the same place as every other log line, and count them.
///
/// Keep the previous hook for `RUST_BACKTRACE` while adding structured telemetry.
fn install_panic_hook(metrics: Arc<metrics::Metrics>) {
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        metrics.panics.fetch_add(1, Ordering::Relaxed);
        tracing::error!(
            panic = %info,
            thread = std::thread::current().name().unwrap_or("unnamed"),
            "a task panicked; whatever it was serving is lost"
        );
        previous(info);
    }));
}

/// Wait for SIGTERM in deployments and Ctrl-C during local development.
async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut terminate) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = terminate.recv() => {}
            }
            return;
        }
        warn!("could not install a SIGTERM handler; falling back to SIGINT only");
    }
    let _ = tokio::signal::ctrl_c().await;
}

#[cfg(test)]
mod logging_tests {
    use super::*;
    use std::io::Write;
    use std::sync::Mutex;

    #[derive(Clone)]
    struct TestWriter(Arc<Mutex<Vec<u8>>>);

    impl Write for TestWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().write(bytes)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[derive(Clone, Copy)]
    struct FixedTime;

    impl FormatTime for FixedTime {
        fn format_time(&self, writer: &mut Writer<'_>) -> std::fmt::Result {
            writer.write_str("2026-08-24T12:34:56.123456Z")
        }
    }

    fn emit_access_event() {
        tracing::info!(
            peer = %"203.0.113.9",
            quoted = "line\n\"slash\\",
            unicode = "서울",
            control = "\u{0001}\t",
            status = 200_u64,
            negative = -42_i64,
            cached = true,
            bytes = &b"ab"[..],
            missing = f64::NAN,
            "request forwarded"
        );
    }

    #[test]
    fn streaming_json_preserves_the_access_log_shape_and_escapes_fields() {
        let output = Arc::new(Mutex::new(Vec::<u8>::new()));
        let test_writer = TestWriter(Arc::clone(&output));
        let subscriber = tracing_subscriber::fmt()
            .event_format(StreamingJson(FixedTime))
            .with_writer(move || test_writer.clone())
            .finish();

        tracing::subscriber::with_default(subscriber, emit_access_event);
        let output = output.lock().unwrap().clone();
        serde_json::from_slice::<serde_json::Value>(&output).unwrap();

        let reference = Arc::new(Mutex::new(Vec::<u8>::new()));
        let reference_writer = TestWriter(Arc::clone(&reference));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_timer(FixedTime)
            .with_writer(move || reference_writer.clone())
            .finish();
        tracing::subscriber::with_default(subscriber, emit_access_event);

        assert_eq!(output, *reference.lock().unwrap());
    }

    #[test]
    fn coalescing_writer_preserves_bytes_across_batches() {
        let mut writer = CoalescingWriter::new(Vec::new(), std::time::Duration::ZERO);
        writer.write_all(b"first\n").unwrap();
        writer.write_all(b"second\n").unwrap();
        writer.flush().unwrap();
        writer.write_all(b"third\n").unwrap();

        assert_eq!(writer.inner, b"first\nsecond\nthird\n");
    }

    #[test]
    fn integer_writer_preserves_fmt_output_at_the_bounds() {
        for value in [0, 1, u64::MAX] {
            let mut output = String::new();
            write_u64(&mut output, value).unwrap();
            assert_eq!(output, value.to_string());
        }
        for value in [i64::MIN, -1, 0, i64::MAX] {
            let mut output = String::new();
            write_i64(&mut output, value).unwrap();
            assert_eq!(output, value.to_string());
        }
        for value in [0, 1, u128::from(u64::MAX), u128::MAX] {
            let mut output = String::new();
            write_u128(&mut output, value).unwrap();
            assert_eq!(output, value.to_string());
        }
        for value in [i128::MIN, -1, 0, i128::MAX] {
            let mut output = String::new();
            write_i128(&mut output, value).unwrap();
            assert_eq!(output, value.to_string());
        }
    }

    #[test]
    fn direct_timestamp_matches_the_stock_timestamp_shape() {
        let cases = [
            (0, 0, "1970-01-01T00:00:00.000000Z"),
            (951_782_400, 123_456_789, "2000-02-29T00:00:00.123456Z"),
            (2_147_483_647, 999, "2038-01-19T03:14:07.000000Z"),
        ];
        for (seconds, nanos, expected) in cases {
            let mut output = String::new();
            write_system_time(
                &mut output,
                std::time::UNIX_EPOCH + std::time::Duration::new(seconds, nanos),
            )
            .unwrap();
            assert_eq!(output, expected);
        }

        let mut output = String::new();
        write_system_time(
            &mut output,
            std::time::UNIX_EPOCH - std::time::Duration::from_micros(1),
        )
        .unwrap();
        assert_eq!(output, "1969-12-31T23:59:59.999999Z");
    }

    #[test]
    fn json_escape_scan_covers_block_boundaries() {
        for prefix in [15, 16, 17, 31, 32, 33] {
            let value = format!("{}\"서울\\\n", "a".repeat(prefix));
            let mut output = String::new();
            write_json_string(&mut output, &value).unwrap();
            assert_eq!(output, serde_json::to_string(&value).unwrap());
        }
        let controls: String = (0..=0x1f).map(char::from).collect();
        let mut output = String::new();
        write_json_string(&mut output, &controls).unwrap();
        assert_eq!(output, serde_json::to_string(&controls).unwrap());
    }

    #[test]
    fn the_descriptor_limit_ends_up_at_the_hard_limit() {
        let reported = raise_descriptor_limit().unwrap();
        // SAFETY: writes only through the pointer it is given, a live local.
        let limit = unsafe {
            let mut limit = std::mem::zeroed::<libc::rlimit>();
            assert_eq!(libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit), 0);
            limit
        };
        assert_eq!(limit.rlim_cur, limit.rlim_max);
        assert_eq!(reported, limit.rlim_cur as u64);
    }
}
