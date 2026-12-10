use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand};
use wireprint::{
    AddressFamily, BuiltinTransport, EndpointEvidence, H3ProbeConfig, Header,
    HostAggregationConfig, Observation, PATH_CLASSIFIER_VERSION, PlatformKind, ProbeConfig,
    ProfileSet, RequestProfile, RoutingAuditSample, RoutingContextCollector, TlsProbeConfig,
    TransportProfile, TransportSet, aggregate_observations, assess_endpoint, audit_routing_samples,
    classify_response, detect_cf_ray_provenance, detect_path_elements_with_body,
    detect_routing_elements, probe_batch, probe_h3, probe_tls,
};

#[derive(Debug, Parser)]
#[command(name = "wireprint", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Send a small benign request batch and emit JSONL observations.
    Probe(ProbeArgs),
    /// Run request profiles × transports × targets as an isolated matrix.
    Matrix(MatrixArgs),
    /// Classify a saved HTTP body using the built-in semantic classifier.
    Classify(ClassifyArgs),
    /// Classify response headers into unordered network-path participation claims.
    Path(PathArgs),
    /// Compare reported Origin-Cf-Ray and Cf-Ray values without inferring network hops.
    Ray(RayArgs),
    /// Classify requested hostname and ordered CNAME targets separately.
    Route(RouteArgs),
    /// Fuse one endpoint/vantage evidence document into termination candidates.
    AssessEndpoint(AssessEndpointArgs),
    /// Observe HTTP/3 and raw peer QUIC transport parameters.
    H3(H3Args),
    /// Observe raw TLS 1.3 server handshake morphology.
    Tls(TlsArgs),
    /// Look up non-scoring BGP prefix / origin-AS routing context for IPs.
    RoutingContext(RoutingContextArgs),
    /// Audit ASN/provider specificity and route diversity from observations or normalized samples.
    AuditRoutingContext(AuditRoutingContextArgs),
    /// Aggregate JSONL probe observations into freshness-aware hostname state.
    AggregateHost(AggregateHostArgs),
}

#[derive(Debug, Args)]
struct ProbeArgs {
    #[arg(required = true)]
    urls: Vec<String>,
    /// Convenient built-in transport alias. Defaults to plain when no transport set is supplied.
    #[arg(long, value_enum, conflicts_with = "transport_set")]
    transport: Option<BuiltinTransport>,
    /// Declarative transport-set JSON file.
    #[arg(long, conflicts_with = "transport")]
    transport_set: Option<PathBuf>,
    /// Select one named profile from --transport-set. Required when it has multiple runnable profiles.
    #[arg(long, requires = "transport_set")]
    transport_name: Option<String>,
    /// Platform used by built-ins whose wire image varies by platform.
    #[arg(long, value_enum, default_value_t = PlatformKind::Macos)]
    platform: PlatformKind,
    #[arg(long = "header", value_name = "NAME:VALUE")]
    headers: Vec<String>,
    #[arg(long, default_value = "cli")]
    profile_name: String,
    #[arg(long, default_value_t = 65_536)]
    body_bytes: usize,
    #[arg(long, default_value_t = 250)]
    delay_ms: u64,
    /// Follow at most this many redirects (default: observe the original response).
    #[arg(long, default_value_t = 0)]
    max_redirects: usize,
    /// Select only addresses of this family for actual TCP connections.
    #[arg(long, value_enum, default_value_t = AddressFamily::Auto)]
    family: AddressFamily,
    #[arg(long)]
    vantage: Option<String>,
    /// Enrich the selected/peer IP with Team Cymru BGP routing context.
    #[arg(long)]
    routing_context: bool,
}

#[derive(Debug, Args)]
struct MatrixArgs {
    #[arg(long)]
    profiles: PathBuf,
    #[arg(long)]
    targets: PathBuf,
    /// Convenient built-in transport aliases. Defaults to plain when no transport set is supplied.
    #[arg(long = "transport", value_enum, conflicts_with = "transport_set")]
    transports: Vec<BuiltinTransport>,
    /// Declarative transport-set JSON file.
    #[arg(long, conflicts_with = "transports")]
    transport_set: Option<PathBuf>,
    /// Select one or more named profiles from --transport-set. Without this, all runnable profiles run.
    #[arg(long = "transport-name", requires = "transport_set")]
    transport_names: Vec<String>,
    /// Platform used by built-ins whose wire image varies by platform.
    #[arg(long, value_enum, default_value_t = PlatformKind::Macos)]
    platform: PlatformKind,
    #[arg(long)]
    output: PathBuf,
    #[arg(long, default_value_t = 65_536)]
    body_bytes: usize,
    #[arg(long, default_value_t = 250)]
    delay_ms: u64,
    /// Follow at most this many redirects (default: observe the original response).
    #[arg(long, default_value_t = 0)]
    max_redirects: usize,
    /// Select only addresses of this family for actual TCP connections.
    #[arg(long, value_enum, default_value_t = AddressFamily::Auto)]
    family: AddressFamily,
    #[arg(long, default_value_t = 500)]
    profile_delay_ms: u64,
    #[arg(long)]
    vantage: Option<String>,
    /// Enrich the selected/peer IP with Team Cymru BGP routing context.
    #[arg(long)]
    routing_context: bool,
}

#[derive(Debug, Args)]
struct H3Args {
    #[arg(required = true)]
    urls: Vec<String>,
    #[arg(long, default_value_t = 1)]
    repeat: usize,
    #[arg(long, default_value_t = 8.0)]
    timeout_secs: f64,
    #[arg(long, value_enum, default_value_t = AddressFamily::Auto)]
    family: AddressFamily,
    #[arg(long)]
    vantage: Option<String>,
    /// Enrich the selected/peer IP with Team Cymru BGP routing context.
    #[arg(long)]
    routing_context: bool,
}

#[derive(Debug, Args)]
struct TlsArgs {
    #[arg(required = true)]
    urls: Vec<String>,
    #[arg(long, default_value_t = 1)]
    repeat: usize,
    #[arg(long, default_value_t = 5.0)]
    handshake_timeout_secs: f64,
    #[arg(long, default_value_t = 2500)]
    post_handshake_ms: u64,
    #[arg(long, value_enum, default_value_t = AddressFamily::Auto)]
    family: AddressFamily,
    #[arg(long)]
    groups: Option<String>,
    #[arg(long)]
    profile_label: Option<String>,
    #[arg(long)]
    vantage: Option<String>,
    /// Enrich the selected/peer IP with Team Cymru BGP routing context.
    #[arg(long)]
    routing_context: bool,
}

#[derive(Debug, Args)]
struct RoutingContextArgs {
    #[arg(required = true)]
    addresses: Vec<IpAddr>,
}

#[derive(Debug, Args)]
struct AuditRoutingContextArgs {
    input: PathBuf,
    /// Input is normalized `RoutingAuditSample` JSONL rather than `Observation` JSONL.
    #[arg(long)]
    samples: bool,
    /// Minimum distinct labeled hosts before an ASN can be called pure-in-sample.
    #[arg(long, default_value_t = 2)]
    min_labeled_hosts: usize,
}

#[derive(Debug, Args)]
struct ClassifyArgs {
    /// Saved HTTP response body for ad-hoc classification.
    #[arg(required_unless_present = "input", conflicts_with = "input")]
    body: Option<PathBuf>,
    #[arg(long, required_unless_present = "input", conflicts_with = "input")]
    status: Option<u16>,
    #[arg(long = "header", value_name = "NAME:VALUE", conflicts_with = "input")]
    headers: Vec<String>,
    /// Replay JSONL rows with status, headers, and optional `body_prefix`.
    #[arg(long, value_name = "JSONL", conflicts_with_all = ["body", "status", "headers"])]
    input: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct PathArgs {
    #[arg(
        long = "header",
        value_name = "NAME:VALUE",
        required_unless_present_any = ["input", "body"],
        conflicts_with = "input"
    )]
    headers: Vec<String>,
    /// Replay JSONL rows with headers and optional captured `body_prefix`.
    #[arg(long, value_name = "JSONL", conflicts_with = "headers")]
    input: Option<PathBuf>,
    /// Captured HTTP body file for identifying body-authored challenge pages.
    #[arg(long, value_name = "FILE", conflicts_with = "input")]
    body: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct RayArgs {
    #[arg(long = "header", value_name = "NAME:VALUE", required = true)]
    headers: Vec<String>,
}

#[derive(Debug, Args)]
struct RouteArgs {
    /// Requested hostname, distinct from DNS CNAME targets.
    #[arg(long, value_name = "HOSTNAME")]
    host: String,
    /// Ordered CNAME targets resolved for --host.
    #[arg(long = "cname", value_name = "TARGET")]
    cnames: Vec<String>,
}

#[derive(Debug, Args)]
struct AssessEndpointArgs {
    input: PathBuf,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Probe(args) => run_probe(args).await,
        Command::Matrix(args) => run_matrix(args).await,
        Command::Classify(args) => run_classify(&args),
        Command::Path(args) => run_path(&args),
        Command::Ray(args) => run_ray(&args),
        Command::Route(args) => run_route(&args),
        Command::AssessEndpoint(args) => run_assess_endpoint(&args),
        Command::H3(args) => run_h3(args).await,
        Command::Tls(args) => run_tls(args).await,
        Command::RoutingContext(args) => run_routing_context(args).await,
        Command::AuditRoutingContext(args) => run_audit_routing_context(&args),
        Command::AggregateHost(args) => run_aggregate_host(&args),
    }
}

async fn run_probe(args: ProbeArgs) -> Result<()> {
    let transport = resolve_probe_transport(&args)?;
    let profile = RequestProfile {
        name: args.profile_name,
        role: None,
        provenance: Some("cli".into()),
        headers: parse_headers(&args.headers)?,
    };
    let config = ProbeConfig {
        body_bytes: args.body_bytes,
        delay: Duration::from_millis(args.delay_ms),
        max_redirects: args.max_redirects,
        address_family: args.family,
        vantage: args.vantage,
        routing_context_collector: args.routing_context.then(RoutingContextCollector::new),
    };
    probe_batch(&profile, &transport, &args.urls, &config, |observation| {
        let mut writer = std::io::stdout().lock();
        write_observation(&mut writer, &observation)
    })
    .await
}

fn positive_duration(seconds: f64, option: &str) -> Result<Duration> {
    let duration = Duration::try_from_secs_f64(seconds)
        .with_context(|| format!("{option} must be a representable positive duration"))?;
    if duration.is_zero() || std::time::Instant::now().checked_add(duration).is_none() {
        bail!("{option} must be a representable positive duration");
    }
    Ok(duration)
}

async fn run_h3(args: H3Args) -> Result<()> {
    if args.repeat == 0 {
        bail!("--repeat must be at least 1");
    }
    let config = H3ProbeConfig {
        timeout: positive_duration(args.timeout_secs, "--timeout-secs")?,
        family: args.family,
        vantage: args.vantage,
        routing_context_collector: args.routing_context.then(RoutingContextCollector::new),
    };
    for url in &args.urls {
        for _ in 0..args.repeat {
            match probe_h3(url, &config).await {
                Ok(observation) => println!("{}", serde_json::to_string(&observation)?),
                Err(error) => println!(
                    "{}",
                    serde_json::json!({
                        "target": url,
                        "connection_address_family": args.family,
                        "result": "error",
                        "error": format!("{error:#}"),
                    })
                ),
            }
        }
    }
    Ok(())
}

async fn run_tls(args: TlsArgs) -> Result<()> {
    if args.repeat == 0 {
        bail!("--repeat must be at least 1");
    }
    let config = TlsProbeConfig {
        handshake_timeout: positive_duration(
            args.handshake_timeout_secs,
            "--handshake-timeout-secs",
        )?,
        post_handshake_window: Duration::from_millis(args.post_handshake_ms),
        family: args.family,
        vantage: args.vantage,
        groups: args.groups,
        profile_label: args.profile_label,
        routing_context_collector: args.routing_context.then(RoutingContextCollector::new),
    };
    for url in &args.urls {
        for _ in 0..args.repeat {
            match probe_tls(url, &config).await {
                Ok(observation) => println!("{}", serde_json::to_string(&observation)?),
                Err(error) => println!(
                    "{}",
                    serde_json::json!({
                        "target": url,
                        "connection_address_family": args.family,
                        "result": "error",
                        "error": format!("{error:#}"),
                    })
                ),
            }
        }
    }
    Ok(())
}

async fn run_routing_context(args: RoutingContextArgs) -> Result<()> {
    let collector = RoutingContextCollector::new();
    for address in args.addresses {
        println!(
            "{}",
            serde_json::to_string(&collector.collect(address, None).await)?
        );
    }
    Ok(())
}

fn run_audit_routing_context(args: &AuditRoutingContextArgs) -> Result<()> {
    if args.min_labeled_hosts == 0 {
        bail!("--min-labeled-hosts must be at least 1");
    }
    let samples = if args.samples {
        read_jsonl::<RoutingAuditSample>(&args.input, "routing audit sample")?
    } else {
        let observations = read_observations(&args.input)?;
        wireprint::samples_from_observations(&observations)
    };
    println!(
        "{}",
        serde_json::to_string_pretty(&audit_routing_samples(&samples, args.min_labeled_hosts))?
    );
    Ok(())
}

async fn run_matrix(args: MatrixArgs) -> Result<()> {
    let profile_set: ProfileSet = serde_json::from_reader(BufReader::new(
        File::open(&args.profiles).with_context(|| format!("open {}", args.profiles.display()))?,
    ))
    .with_context(|| format!("parse {}", args.profiles.display()))?;
    if profile_set.profiles.is_empty() {
        bail!("profile set is empty");
    }
    let targets = read_targets(&args.targets)?;
    if targets.is_empty() {
        bail!("target set is empty");
    }
    let transports = resolve_matrix_transports(&args)?;

    if let Some(parent) = args.output.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(&args.output)
        .with_context(|| format!("open {}", args.output.display()))?;
    let mut writer = BufWriter::new(file);
    let config = ProbeConfig {
        body_bytes: args.body_bytes,
        delay: Duration::from_millis(args.delay_ms),
        max_redirects: args.max_redirects,
        address_family: args.family,
        vantage: args.vantage.clone(),
        routing_context_collector: args.routing_context.then(RoutingContextCollector::new),
    };

    for (transport_index, transport) in transports.iter().enumerate() {
        for (profile_index, profile) in profile_set.profiles.iter().enumerate() {
            if transport_index > 0 || profile_index > 0 {
                tokio::time::sleep(Duration::from_millis(args.profile_delay_ms)).await;
            }
            probe_batch(profile, transport, &targets, &config, |observation| {
                write_observation(&mut writer, &observation)
            })
            .await?;
        }
    }
    Ok(())
}

fn write_observation(writer: &mut impl Write, observation: &Observation) -> Result<()> {
    serde_json::to_writer(&mut *writer, observation)?;
    writer.write_all(b"\n")?;
    writer.flush()?;
    Ok(())
}

fn resolve_probe_transport(args: &ProbeArgs) -> Result<TransportProfile> {
    let Some(path) = args.transport_set.as_ref() else {
        return Ok(args
            .transport
            .unwrap_or(BuiltinTransport::Plain)
            .into_profile(args.platform));
    };
    let set = read_transport_set(path)?;
    if let Some(name) = args.transport_name.as_deref() {
        return select_named_transport(&set, name);
    }
    let mut runnable = set
        .transports
        .into_iter()
        .filter(TransportProfile::runnable)
        .collect::<Vec<_>>();
    match runnable.len() {
        0 => bail!("transport set has no runnable profiles"),
        1 => Ok(runnable.remove(0)),
        count => {
            bail!("transport set has {count} runnable profiles; choose one with --transport-name")
        }
    }
}

fn resolve_matrix_transports(args: &MatrixArgs) -> Result<Vec<TransportProfile>> {
    let Some(path) = args.transport_set.as_ref() else {
        let builtins = if args.transports.is_empty() {
            vec![BuiltinTransport::Plain]
        } else {
            args.transports.clone()
        };
        return Ok(builtins
            .into_iter()
            .map(|transport| transport.into_profile(args.platform))
            .collect());
    };

    let set = read_transport_set(path)?;
    if args.transport_names.is_empty() {
        let runnable = set
            .transports
            .into_iter()
            .filter(TransportProfile::runnable)
            .collect::<Vec<_>>();
        if runnable.is_empty() {
            bail!("transport set has no runnable profiles");
        }
        return Ok(runnable);
    }

    args.transport_names
        .iter()
        .map(|name| select_named_transport(&set, name))
        .collect()
}

fn select_named_transport(set: &TransportSet, name: &str) -> Result<TransportProfile> {
    let profile = set
        .transports
        .iter()
        .find(|profile| profile.name == name)
        .with_context(|| format!("transport profile not found: {name}"))?
        .clone();
    if !profile.runnable() {
        bail!(
            "transport profile '{name}' is observational only and has no runnable implementation"
        );
    }
    Ok(profile)
}

fn read_transport_set(path: &Path) -> Result<TransportSet> {
    let set: TransportSet = serde_json::from_reader(BufReader::new(
        File::open(path).with_context(|| format!("open {}", path.display()))?,
    ))
    .with_context(|| format!("parse {}", path.display()))?;
    set.validate()?;
    Ok(set)
}

fn run_classify(args: &ClassifyArgs) -> Result<()> {
    if let Some(input) = &args.input {
        return replay_jsonl(input, "classify", classify_outcome_replay_row);
    }

    let body_path = args
        .body
        .as_ref()
        .context("classify requires a body file or --input")?;
    let status = args
        .status
        .context("classify requires --status or --input")?;
    let body = std::fs::read(body_path).with_context(|| format!("read {}", body_path.display()))?;
    let headers = parse_headers(&args.headers)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&classify_response(status, &headers, &body))?
    );
    Ok(())
}

/// Process replay streams line by line without buffering the archive in memory.
fn replay_jsonl(
    input: &Path,
    operation: &str,
    mut update: impl FnMut(&mut serde_json::Value) -> Result<()>,
) -> Result<()> {
    let reader =
        BufReader::new(File::open(input).with_context(|| format!("open {}", input.display()))?);
    for (index, line) in reader.lines().enumerate() {
        let line_number = index + 1;
        let line = line.with_context(|| format!("read {} line {line_number}", input.display()))?;
        if line.trim().is_empty() {
            continue;
        }
        let mut row: serde_json::Value = serde_json::from_str(&line)
            .with_context(|| format!("parse {} line {line_number}", input.display()))?;
        update(&mut row)
            .with_context(|| format!("{operation} {} line {line_number}", input.display()))?;
        println!("{}", serde_json::to_string(&row)?);
    }
    Ok(())
}

fn replay_headers(
    object: &serde_json::Map<String, serde_json::Value>,
    kind: &str,
) -> Result<Vec<Header>> {
    serde_json::from_value(
        object
            .get("headers")
            .with_context(|| format!("{kind} replay row must contain a `headers` array"))?
            .clone(),
    )
    .with_context(|| format!("{kind} replay `headers` must match the Header schema"))
}

fn replay_body_prefix<'a>(
    object: &'a serde_json::Map<String, serde_json::Value>,
    kind: &str,
) -> Result<&'a [u8]> {
    match object.get("body_prefix") {
        Some(serde_json::Value::String(text)) => Ok(text.as_bytes()),
        Some(serde_json::Value::Null) | None => Ok(&[]),
        Some(_) => bail!("{kind} replay `body_prefix` must be a string or null"),
    }
}

fn classify_outcome_replay_row(row: &mut serde_json::Value) -> Result<()> {
    let object = row
        .as_object_mut()
        .context("outcome replay row must be a JSON object")?;
    let headers = replay_headers(object, "outcome")?;
    let status = object
        .get("status")
        .and_then(serde_json::Value::as_u64)
        .and_then(|value| u16::try_from(value).ok())
        .context("outcome replay `status` must be a valid HTTP status integer")?;
    let body = replay_body_prefix(object, "outcome")?;
    let outcome = classify_response(status, &headers, body);
    let _ = object.insert("outcome".into(), serde_json::to_value(outcome)?);
    Ok(())
}

fn run_ray(args: &RayArgs) -> Result<()> {
    let headers = parse_headers(&args.headers)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&detect_cf_ray_provenance(&headers))?
    );
    Ok(())
}

fn run_path(args: &PathArgs) -> Result<()> {
    let Some(input) = &args.input else {
        let headers = parse_headers(&args.headers)?;
        let body = args.body.as_ref().map_or_else(
            || Ok(Vec::new()),
            |file| std::fs::read(file).with_context(|| format!("read {}", file.display())),
        )?;
        println!(
            "{}",
            serde_json::to_string_pretty(&detect_path_elements_with_body(&headers, &body))?
        );
        return Ok(());
    };

    replay_jsonl(input, "classify", classify_path_replay_row)
}

fn classify_path_replay_row(row: &mut serde_json::Value) -> Result<()> {
    let object = row
        .as_object_mut()
        .context("path replay row must be a JSON object")?;
    let headers = replay_headers(object, "path")?;
    let body = replay_body_prefix(object, "path")?;
    let elements = detect_path_elements_with_body(&headers, body);
    let _ = object.insert(
        "path_classifier".into(),
        serde_json::Value::String(PATH_CLASSIFIER_VERSION.into()),
    );
    let _ = object.insert("path_elements".into(), serde_json::to_value(elements)?);
    if let Some(ray) = detect_cf_ray_provenance(&headers) {
        let _ = object.insert("cf_ray_provenance".into(), serde_json::to_value(ray)?);
    } else {
        // Do not preserve stale computed diagnostics after editing replay headers.
        let _ = object.remove("cf_ray_provenance");
    }
    Ok(())
}

fn run_route(args: &RouteArgs) -> Result<()> {
    println!(
        "{}",
        serde_json::to_string_pretty(&detect_routing_elements(&args.host, &args.cnames))?
    );
    Ok(())
}

fn run_assess_endpoint(args: &AssessEndpointArgs) -> Result<()> {
    let evidence: EndpointEvidence = serde_json::from_reader(BufReader::new(
        File::open(&args.input).with_context(|| format!("open {}", args.input.display()))?,
    ))
    .with_context(|| format!("parse {}", args.input.display()))?;
    println!(
        "{}",
        serde_json::to_string_pretty(&assess_endpoint(&evidence))?
    );
    Ok(())
}

fn parse_headers(values: &[String]) -> Result<Vec<Header>> {
    let mut headers = Vec::new();
    for item in values {
        let Some((name, value)) = item.split_once(':') else {
            bail!("header must be NAME:VALUE: {item}");
        };
        headers.push(Header {
            name: name.trim().to_ascii_lowercase(),
            value: value.trim_start().to_owned(),
        });
    }
    Ok(headers)
}

fn read_targets(path: &Path) -> Result<Vec<String>> {
    let reader =
        BufReader::new(File::open(path).with_context(|| format!("open {}", path.display()))?);
    let mut targets = Vec::new();
    for line in reader.lines() {
        let line = line?;
        let value = line.trim();
        if value.is_empty() || value.starts_with('#') {
            continue;
        }
        if !(value.starts_with("https://") || value.starts_with("http://")) {
            bail!("target is not an http(s) URL: {value}");
        }
        targets.push(value.to_owned());
    }
    Ok(targets)
}

#[derive(Debug, Args)]
struct AggregateHostArgs {
    input: PathBuf,
    #[arg(long, default_value_t = 6)]
    freshness_hours: u64,
    #[arg(long, default_value_t = 60)]
    support_bucket_minutes: u64,
}

fn run_aggregate_host(args: &AggregateHostArgs) -> Result<()> {
    let observations = read_observations(&args.input)?;
    let config = HostAggregationConfig {
        freshness_window_ms: u128::from(args.freshness_hours) * 60 * 60 * 1000,
        support_bucket_ms: u128::from(args.support_bucket_minutes) * 60 * 1000,
    };
    println!(
        "{}",
        serde_json::to_string_pretty(&aggregate_observations(&observations, config))?
    );
    Ok(())
}

fn read_observations(path: &Path) -> Result<Vec<Observation>> {
    read_jsonl(path, "wireprint observation")
}

fn read_jsonl<T>(path: &Path, kind: &str) -> Result<Vec<T>>
where
    T: serde::de::DeserializeOwned,
{
    let reader =
        BufReader::new(File::open(path).with_context(|| format!("open {}", path.display()))?);
    let mut values = Vec::new();
    for (index, line) in reader.lines().enumerate() {
        let line = line?;
        let value = line.trim();
        if value.is_empty() || value.starts_with('#') {
            continue;
        }
        values.push(
            serde_json::from_str(value).with_context(|| {
                format!("parse {} line {} as {kind}", path.display(), index + 1)
            })?,
        );
    }
    Ok(values)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duration_arguments_reject_unrepresentable_and_zero_values() -> Result<()> {
        for seconds in [f64::NAN, f64::INFINITY, -1.0, 0.0, 1e-12, 1e100] {
            assert!(positive_duration(seconds, "timeout").is_err());
        }
        assert_eq!(
            positive_duration(0.5, "timeout")?,
            Duration::from_millis(500)
        );
        Ok(())
    }

    #[test]
    fn shared_replay_fields_keep_optional_body_and_report_kind() {
        let row = serde_json::json!({
            "headers": [{"name":"Content-Type","value":"text/plain"}],
            "body_prefix": null
        });
        let object = row.as_object().unwrap();
        assert_eq!(replay_headers(object, "outcome").unwrap().len(), 1);
        assert_eq!(replay_body_prefix(object, "path").unwrap(), &[] as &[u8]);

        let invalid = serde_json::json!({"headers": [], "body_prefix": 3});
        let error = replay_body_prefix(invalid.as_object().unwrap(), "path").unwrap_err();
        assert!(error.to_string().contains("path replay"));
    }

    #[test]
    fn path_replay_preserves_input_fields_and_adds_versioned_results() {
        let mut row = serde_json::json!({
            "source_file": "capture.har",
            "status": 200,
            "headers": [
                {"name": "eagleid", "value": "abc123"},
                {"name": "x-swift-savetime", "value": "Wed, 28 Oct 2026 15:05:11 GMT"}
            ]
        });

        classify_path_replay_row(&mut row).unwrap();

        assert_eq!(row["source_file"], "capture.har");
        assert_eq!(row["status"], 200);
        assert_eq!(row["path_classifier"], PATH_CLASSIFIER_VERSION);
        let elements = row["path_elements"].as_array().unwrap();
        assert!(elements.iter().any(|element| {
            element["role"] == "edge_provider" && element["product"] == "alibaba-cloud-edge"
        }));
        assert!(elements.iter().any(|element| {
            element["role"] == "cache" && element["product"] == "alibaba-cloud-cdn"
        }));
    }

    #[test]
    fn path_replay_keeps_ray_provenance_separate_from_provider_roles() {
        let mut row = serde_json::json!({
            "host": "video.twimg.com",
            "headers": [
                {"name": "Origin-Cf-Ray", "value": "a4f19422ddb5bfe4-FRA"},
                {"name": "Cf-Ray", "value": "a4f19422ddb5bfe4-WAW"}
            ]
        });
        classify_path_replay_row(&mut row).unwrap();
        assert_eq!(
            row["cf_ray_provenance"]["relation"],
            "same_id_different_colo"
        );
        assert_eq!(
            row["cf_ray_provenance"]["classifier"],
            wireprint::CF_RAY_PROVENANCE_VERSION
        );
        assert_eq!(row["path_classifier"], PATH_CLASSIFIER_VERSION);
        assert_eq!(row["path_elements"].as_array().unwrap().len(), 1);
        assert_eq!(row["path_elements"][0]["product"], "cloudflare");

        let _ = row["headers"].as_array_mut().unwrap().remove(0);
        classify_path_replay_row(&mut row).unwrap();
        assert!(row.get("cf_ray_provenance").is_none());
    }

    #[test]
    fn ray_cli_args_accept_header_pairs_case_insensitively() {
        let cli = Cli::try_parse_from([
            "wireprint",
            "ray",
            "--header",
            "origin-cf-ray:a46f918fcf090d25-FRA",
            "--header",
            "CF-Ray:a470db0ecd08526b-PRG",
        ])
        .unwrap();
        let Command::Ray(args) = cli.command else {
            panic!("expected ray command");
        };
        let headers = parse_headers(&args.headers).unwrap();
        assert_eq!(
            detect_cf_ray_provenance(&headers).unwrap().relation,
            wireprint::CfRayRelation::DifferentIdDifferentColo
        );
    }

    #[test]
    fn path_replay_rejects_rows_without_headers() {
        let mut row = serde_json::json!({"source_file": "capture.har"});
        let error = classify_path_replay_row(&mut row).unwrap_err();
        assert!(error.to_string().contains("headers"));
    }

    #[test]
    fn outcome_replay_preserves_source_and_replaces_stale_classification() {
        let mut row = serde_json::json!({
            "case": "aws-captcha",
            "status": 405,
            "headers": [{"name": "X-Amzn-Waf-Action", "value": "captcha"}],
            "body_prefix": null,
            "outcome": {"kind":"content_like","classifier":"stale","evidence":[]},
            "additional": {"keep": [1,2,3]}
        });
        classify_outcome_replay_row(&mut row).unwrap();
        assert_eq!(row["outcome"]["classifier"], "builtin-v10");
        assert_eq!(row["outcome"]["kind"], "captcha");
        assert_eq!(
            row["outcome"]["evidence"][0],
            "header:x-amzn-waf-action=captcha"
        );
        assert_eq!(row["additional"], serde_json::json!({"keep": [1,2,3]}));
        assert_eq!(row["case"], "aws-captcha");
    }

    #[test]
    fn outcome_replay_uses_body_prefix_without_fabricating_headers() {
        let mut row = serde_json::json!({
            "status": 200,
            "headers": [],
            "body_prefix": r#"<script id="anubis_version">1</script><script id="anubis_challenge">2</script>"#
        });
        classify_outcome_replay_row(&mut row).unwrap();
        assert_eq!(row["outcome"]["kind"], "challenge");
        assert_eq!(
            row["outcome"]["evidence"][0],
            "body:anubis-version+challenge-scripts"
        );
    }

    #[test]
    fn outcome_replay_rejects_invalid_header_body_and_status_fields() {
        for mut row in [
            serde_json::json!({"status": "403", "headers": []}),
            serde_json::json!({"status": -1, "headers": []}),
            serde_json::json!({"status": 65536, "headers": []}),
            serde_json::json!({"status": 403, "headers": "not-an-array"}),
            serde_json::json!({"status": 403, "headers": [], "body_prefix": 12}),
            serde_json::json!({"status": 403, "headers": [], "body_prefix": []}),
        ] {
            assert!(classify_outcome_replay_row(&mut row).is_err(), "{row}");
        }
    }
}
