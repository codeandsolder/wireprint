//! Cross-layer HTTP edge fingerprinting and benign request-identity differential tooling.
//!
//! Wireprint keeps request identity, client transport, concrete network-path evidence,
//! response semantics, and freshness-aware endpoint/hostname fusion as separate axes.
//! The library exposes the classifiers, evidence model, transport profiles, and probe
//! primitives used by the `wireprint` command-line binary.

pub mod address_family;
mod body;
pub mod cf_ray;
pub mod classify;
#[cfg(feature = "active-probes")]
pub mod dns;
mod dns_graph;
pub mod fusion;
pub mod h2;
pub mod h3;
#[cfg(feature = "active-probes")]
pub mod h3_probe;
pub mod host;
mod html;
#[cfg(feature = "active-probes")]
mod http_probe;
#[cfg(feature = "active-probes")]
mod http_redirect;
#[cfg(feature = "active-probes")]
mod hyper_probe;
pub mod model;
pub mod normalize;
pub mod passive;
pub mod path;
#[cfg(feature = "active-probes")]
pub mod probe;
#[cfg(feature = "active-probes")]
mod probe_common;
pub mod routing;
pub mod routing_audit;
#[cfg(feature = "active-probes")]
pub mod routing_context;
pub mod tls;
#[cfg(feature = "active-probes")]
pub mod tls_probe;
pub use wireprint_transport as transport;

pub use address_family::AddressFamily;
pub use body::BodyPrefix;
pub use cf_ray::{CF_RAY_PROVENANCE_VERSION, detect_cf_ray_provenance};
pub use classify::{OUTCOME_CLASSIFIER_VERSION, classify_response};
#[cfg(feature = "active-probes")]
pub use dns::DNS_CAPTURE_VERSION;
pub use fusion::{ENDPOINT_FUSION_VERSION, assess_endpoint};
pub use h2::{
    H2_PREFACE_CLASSIFIER_VERSION, H2ControlFrame, H2FingerprintMatch, H2FingerprintMatchKind,
    H2ServerPreface, H2Setting, classify_h2_preface, provider_signals as h2_provider_signals,
};
pub use h3::{
    H3_QUIC_CLASSIFIER_VERSION, H3FingerprintMatch, H3FingerprintMatchKind, H3ServerFingerprint,
    H3Setting, QuicStableTransportParameters, QuicTransportParameterWire, QuicTransportStructure,
    QuicVersionInformation, classify_h3_quic, provider_signals as h3_provider_signals,
};
#[cfg(feature = "active-probes")]
pub use h3_probe::{H3ProbeConfig, probe_h3};
pub use host::{
    DEFAULT_HOST_FRESHNESS_WINDOW_MS, DEFAULT_SUPPORT_BUCKET_MS, HOST_FUSION_VERSION,
    HostAggregationConfig, HostAssessment, HostFreshnessBasis, HostProviderMembership,
    HostProviderState, HostProviderSupport, HostRouteGroup, HostSupportGroup, aggregate_host,
    aggregate_observations,
};
pub use model::{
    CfRayHeaderValue, CfRayProvenance, CfRayRelation, DnsCnameLink, DnsProvenance, DnsRouteAnswer,
    EndpointAssessment, EndpointEvidence, Header, Observation, Outcome, OutcomeKind, PathElement,
    PathElementRole, ProfileSet, ProviderCandidate, ProviderEvidenceChannel, ProviderSignal,
    ProviderSupport, RedirectHop, RequestProfile, RoutingContext, RoutingContextSnapshot,
    RoutingSnapshotBinding, TerminationState, observation_routing_address,
};
pub use normalize::{NORMALIZER_VERSION, normalize_response_template};
pub use path::{PATH_CLASSIFIER_VERSION, detect_path_elements, detect_path_elements_with_body};
#[cfg(feature = "active-probes")]
pub use probe::{ProbeConfig, probe_batch};
pub use routing::{
    ROUTING_CLASSIFIER_VERSION, detect_routing_elements, detect_routing_snapshot_elements,
};
pub use routing_audit::{
    AsnAuditClass, AsnRoutingAudit, HostRoutingAudit, ProviderAsnAudit,
    ROUTING_CONTEXT_AUDIT_VERSION, RoutingAuditSample, RoutingContextAudit, audit_routing_samples,
    samples_from_observations,
};
#[cfg(feature = "active-probes")]
pub use routing_context::{
    ROUTING_CONTEXT_VERSION, RoutingContextCollector, enrich_observation as enrich_routing_context,
};
pub use tls::{
    TLS_MORPHOLOGY_VERSION, TlsExtensionShape, TlsHandshakeMessageShape, TlsMorphologyMatch,
    TlsServerMorphology, TlsSessionTicketShape, provider_signals as tls_provider_signals,
};
#[cfg(feature = "active-probes")]
pub use tls_probe::{TlsProbeConfig, probe_tls};
pub use transport::{
    BuiltinTransport, HyperRustlsProfileKind, PlatformKind, TRANSPORT_SCHEMA_VERSION,
    TransportImplementation, TransportObservation, TransportObservationCompleteness,
    TransportProfile, TransportSet, WreqMeasuredProfileKind,
};
