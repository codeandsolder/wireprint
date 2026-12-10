use wireprint::{
    Header, PathElement, PathElementRole, detect_path_elements, detect_path_elements_with_body,
};

fn header(name: &str, value: &str) -> Header {
    Header {
        name: name.into(),
        value: value.into(),
    }
}

fn has(elements: &[PathElement], role: &PathElementRole, product: &str) -> bool {
    elements
        .iter()
        .any(|element| &element.role == role && element.product == product)
}

#[test]
fn downstream_platform_headers_do_not_become_outer_provider_claims() {
    let elements = detect_path_elements(&[
        header("x-vercel-id", "fra1::abc"),
        header("x-azure-ref", "20261021T000000Z-abc"),
    ]);

    assert!(has(
        &elements,
        &PathElementRole::ApplicationPlatform,
        "vercel"
    ));
    assert!(has(
        &elements,
        &PathElementRole::ApplicationPlatform,
        "azure-front-door"
    ));
    assert!(
        !elements
            .iter()
            .any(|element| element.role == PathElementRole::EdgeProvider)
    );
}

#[test]
fn barracuda_capture_keeps_azure_front_door_as_platform_only() {
    let elements = detect_path_elements(&[
        header("x-served-by", "cache-lcy-eglc8600044-LCY"),
        header("x-cache", "TCP_REMOTE_HIT"),
        header(
            "x-azure-ref",
            "20261009T171503Z-r1d9499f5f895ks5hC1WAWmgs40000001heg00000000tfsr",
        ),
    ]);

    assert!(has(
        &elements,
        &PathElementRole::ApplicationPlatform,
        "azure-front-door"
    ));
    assert!(!elements.iter().any(|element| element.product == "fastly"));
    assert!(
        !elements
            .iter()
            .any(|element| element.role == PathElementRole::EdgeProvider)
    );
}

#[test]
fn generic_cache_vocabulary_does_not_imply_fastly() {
    let elements = detect_path_elements(&[
        header("x-served-by", "cache-fra-eddf8230134-FRA"),
        header("x-cache", "HIT"),
    ]);

    assert!(!elements.iter().any(|element| element.product == "fastly"));
}

#[test]
fn multi_layer_datadome_varnish_fastly_response_is_preserved() {
    let elements = detect_path_elements(&[
        header("server", "DataDome"),
        header("via", "1.1 varnish"),
        header("x-fastly-backend-reqs", "10"),
        header(
            "set-cookie",
            "datadome=opaque; Max-Age=31536000; Domain=.example.com; Path=/; Secure",
        ),
    ]);

    assert!(has(&elements, &PathElementRole::BotManagement, "datadome"));
    assert!(has(&elements, &PathElementRole::Cache, "varnish"));
    assert!(has(&elements, &PathElementRole::Cache, "fastly"));
    assert!(!has(&elements, &PathElementRole::EdgeProvider, "fastly"));
}

#[test]
fn aws_api_gateway_and_application_load_balancer_are_separate_elements() {
    let elements = detect_path_elements(&[
        header("x-amz-apigw-id", "abc123="),
        header("set-cookie", "AWSALB=opaque; Path=/; SameSite=None; Secure"),
    ]);

    assert!(has(
        &elements,
        &PathElementRole::ApiGateway,
        "aws-api-gateway"
    ));
    assert!(has(
        &elements,
        &PathElementRole::LoadBalancer,
        "aws-application-load-balancer"
    ));
}

#[test]
fn f5_ltm_and_asm_cookie_markers_are_distinct() {
    let elements = detect_path_elements(&[
        header("set-cookie", "BIGipServerpayments=opaque; Path=/"),
        header("set-cookie", "TS01e598a2=opaque; Path=/; Secure"),
    ]);

    assert!(has(
        &elements,
        &PathElementRole::LoadBalancer,
        "f5-big-ip-ltm"
    ));
    assert!(has(&elements, &PathElementRole::Waf, "f5-big-ip-asm"));
}

#[test]
fn cloudflare_can_contribute_four_distinct_path_roles() {
    let elements = detect_path_elements(&[
        header("server", "cloudflare"),
        header("cf-ray", "abc-FRA"),
        header("set-cookie", "__cf_bm=opaque; Path=/; Secure"),
        header("set-cookie", "__cflb=opaque; Path=/; Secure"),
        header("set-cookie", "cf_clearance=opaque; Path=/; Secure"),
    ]);

    assert!(has(&elements, &PathElementRole::EdgeProvider, "cloudflare"));
    assert!(has(
        &elements,
        &PathElementRole::BotManagement,
        "cloudflare-bot-management"
    ));
    assert!(has(
        &elements,
        &PathElementRole::LoadBalancer,
        "cloudflare-load-balancer"
    ));
    assert!(has(
        &elements,
        &PathElementRole::SecurityMiddleware,
        "cloudflare-security"
    ));
}

#[test]
fn kong_and_envoy_can_coexist() {
    let elements = detect_path_elements(&[
        header("via", "kong/3.8.0"),
        header("x-kong-proxy-latency", "2"),
        header("x-envoy-upstream-service-time", "4"),
    ]);

    assert!(has(&elements, &PathElementRole::ApiGateway, "kong"));
    assert!(has(&elements, &PathElementRole::ReverseProxy, "envoy"));
}

#[test]
fn azure_application_gateway_affinity_cookie_is_load_balancer_evidence() {
    let elements = detect_path_elements(&[header(
        "set-cookie",
        "ApplicationGatewayAffinity=opaque; Path=/",
    )]);

    assert!(has(
        &elements,
        &PathElementRole::LoadBalancer,
        "azure-application-gateway"
    ));
}

#[test]
fn generic_aws_request_id_does_not_imply_api_gateway() {
    let elements = detect_path_elements(&[header("x-amzn-requestid", "abc")]);
    assert!(!has(
        &elements,
        &PathElementRole::ApiGateway,
        "aws-api-gateway"
    ));
}

#[test]
fn google_via_is_application_load_balancer_participation() {
    let elements = detect_path_elements(&[header("via", "1.1 google, 1.1 varnish")]);
    assert!(has(
        &elements,
        &PathElementRole::LoadBalancer,
        "google-cloud-application-load-balancer"
    ));
    assert!(has(&elements, &PathElementRole::Cache, "varnish"));
}

#[test]
fn netscaler_persistence_cookie_is_load_balancer_evidence() {
    let elements = detect_path_elements(&[header(
        "set-cookie",
        "NSC_abcd=ffffffff09a0aa0a45525d5f4f58455e445a4a423660; path=/; HttpOnly",
    )]);
    assert!(has(
        &elements,
        &PathElementRole::LoadBalancer,
        "netscaler-adc"
    ));
}

#[test]
fn squid_via_and_error_headers_identify_cache_participation() {
    let elements = detect_path_elements(&[
        header("via", "1.1 proxy.example (squid/6.10)"),
        header("x-squid-error", "ERR_ACCESS_DENIED 0"),
    ]);
    assert!(has(&elements, &PathElementRole::Cache, "squid"));
}

#[test]
fn fortiweb_session_cookie_is_waf_evidence() {
    let elements = detect_path_elements(&[header(
        "set-cookie",
        "cookiesession1=K8BXT3TNYUM710UEGWC8IQBTPX9PRWHB; path=/; HttpOnly",
    )]);
    assert!(has(&elements, &PathElementRole::Waf, "fortiweb"));
}

#[test]
fn fastly_artisanal_bits_is_edge_but_akamai_netstorage_is_origin() {
    let fastly = detect_path_elements(&[header("server", "Artisanal bits")]);
    assert!(has(&fastly, &PathElementRole::EdgeProvider, "fastly"));

    let akamai = detect_path_elements(&[header("server", "AkamaiNetStorage")]);
    assert!(has(
        &akamai,
        &PathElementRole::OriginService,
        "akamai-netstorage"
    ));
    assert!(!has(&akamai, &PathElementRole::EdgeProvider, "akamai"));
}

#[test]
fn common_server_implementations_are_not_promoted_to_edge_providers() {
    for (server, product) in [
        ("Apache/2.4.65", "apache-http-server"),
        ("Microsoft-IIS/10.0", "microsoft-iis"),
        ("LiteSpeed", "litespeed"),
        ("sffe", "sffe"),
        ("GSE", "gse"),
    ] {
        let elements = detect_path_elements(&[header("server", server)]);
        assert!(has(
            &elements,
            &PathElementRole::ServerImplementation,
            product
        ));
        assert!(
            !elements
                .iter()
                .any(|element| element.role == PathElementRole::EdgeProvider)
        );
    }
}

#[test]
fn kong_request_id_alone_is_gateway_evidence() {
    let elements = detect_path_elements(&[header("x-kong-request-id", "8d4d0e93")]);
    assert!(has(&elements, &PathElementRole::ApiGateway, "kong"));
}

#[test]
fn platform_request_ids_do_not_become_origin_server_claims() {
    let elements = detect_path_elements(&[
        header("rndr-id", "abc123"),
        header("x-railway-upstream-zone", "railway/europe-west4-drams3a"),
    ]);
    assert!(has(
        &elements,
        &PathElementRole::ApplicationPlatform,
        "render"
    ));
    assert!(has(
        &elements,
        &PathElementRole::ApplicationPlatform,
        "railway"
    ));
    assert!(
        !elements
            .iter()
            .any(|element| element.role == PathElementRole::ServerImplementation)
    );
}

#[test]
fn fly_response_markers_are_edge_participation_evidence() {
    let elements = detect_path_elements(&[
        header("server", "Fly/1782112b (2025-01-09)"),
        header("via", "2 fly.io"),
        header("fly-request-id", "01JHNX6S1BW8JVCCYG28CGQBWN-chi"),
    ]);
    assert!(has(&elements, &PathElementRole::EdgeProvider, "fly-io"));
}

#[test]
fn akamai_grn_shaped_cdn_trace_id_is_edge_evidence() {
    let elements =
        detect_path_elements(&[header("x-cdn-traceid", "0.c43ad417.1790784936.9ebf21b5")]);
    assert!(has(&elements, &PathElementRole::EdgeProvider, "akamai"));

    for non_akamai_value in [
        "a42ab28e1b50bf23-WAW",
        "0.c43ad417.not-a-time.9ebf21b5",
        "0.not-hex.1790784936.9ebf21b5",
        "1.c43ad417.1790784936.9ebf21b5",
        "0.c43ad417.1790784936.9ebf21b5.extra",
    ] {
        let elements = detect_path_elements(&[header("x-cdn-traceid", non_akamai_value)]);
        assert!(!has(&elements, &PathElementRole::EdgeProvider, "akamai"));
    }

    let unrelated_header =
        detect_path_elements(&[header("x-example-trace", "0.c43ad417.1790784936.9ebf21b5")]);
    assert!(!has(
        &unrelated_header,
        &PathElementRole::EdgeProvider,
        "akamai"
    ));
}

#[test]
fn fastly_specific_cache_headers_do_not_claim_outer_edge() {
    for name in ["fastly-debug-path", "fastly-debug-ttl", "fastly-restarts"] {
        let elements = detect_path_elements(&[header(name, "1")]);
        assert!(has(&elements, &PathElementRole::Cache, "fastly"));
        assert!(!has(&elements, &PathElementRole::EdgeProvider, "fastly"));
    }
}

#[test]
fn fastly_x_timer_is_cache_participation_not_outer_edge() {
    let elements = detect_path_elements(&[header("x-timer", "S1793200580.826505,VS0,VE15")]);
    assert!(has(&elements, &PathElementRole::Cache, "fastly"));
    assert!(!has(&elements, &PathElementRole::EdgeProvider, "fastly"));

    for non_fastly_value in [
        "738",
        "S1793200580,VS0,VE15",
        "S1793200580.826505,VS1,VE15",
        "Sbad,VS0,VE15",
    ] {
        let elements = detect_path_elements(&[header("x-timer", non_fastly_value)]);
        assert!(!elements.iter().any(|element| element.product == "fastly"));
    }
}

#[test]
fn generic_x_cache_hits_does_not_imply_fastly() {
    let elements = detect_path_elements(&[header("x-cache-hits", "17")]);
    assert!(!elements.iter().any(|element| element.product == "fastly"));
}

#[test]
fn bunny_cache_metadata_can_survive_without_bunny_server_banner() {
    let elements = detect_path_elements(&[
        header("cdn-pullzone", "876725"),
        header("cdn-requestid", "6270904e7bf6eea7f431a0d81482c168"),
    ]);
    assert!(has(&elements, &PathElementRole::Cache, "bunnycdn"));
    assert!(!has(&elements, &PathElementRole::EdgeProvider, "bunnycdn"));
}

#[test]
fn google_frontend_banner_is_google_edge_evidence() {
    let elements = detect_path_elements(&[header("server", "Google Frontend")]);
    assert!(has(&elements, &PathElementRole::EdgeProvider, "google-gfe"));
}

#[test]
fn railway_separates_entry_edge_from_upstream_zone() {
    let elements = detect_path_elements(&[
        header("x-railway-edge", "fra1"),
        header("x-railway-upstream-zone", "railway/europe-west4-drams3a"),
    ]);
    assert!(has(&elements, &PathElementRole::EdgeProvider, "railway"));
    assert!(has(
        &elements,
        &PathElementRole::ApplicationPlatform,
        "railway"
    ));
}

#[test]
fn gateway_products_use_product_specific_response_markers() {
    for (headers, product) in [
        (vec![header("server", "APISIX/3.16.0")], "apache-apisix"),
        (vec![header("x-krakend-completed", "true")], "krakend"),
        (vec![header("x-tyk-cached-response", "1")], "tyk"),
    ] {
        let elements = detect_path_elements(&headers);
        assert!(has(&elements, &PathElementRole::ApiGateway, product));
    }
}

#[test]
fn linkerd_proxy_error_is_mesh_participation() {
    let elements = detect_path_elements(&[header(
        "l5d-proxy-error",
        "logical service example:80: service in fail-fast",
    )]);
    assert!(has(&elements, &PathElementRole::ServiceMesh, "linkerd"));
}

#[test]
fn akamai_bm_sv_is_bot_manager_evidence() {
    let elements = detect_path_elements(&[header("set-cookie", "bm_sv=opaque; path=/; secure")]);
    assert!(has(
        &elements,
        &PathElementRole::BotManagement,
        "akamai-bot-manager"
    ));
}

#[test]
fn s3_compatible_origin_can_be_preserved_behind_fastly_without_claiming_aws() {
    let elements = detect_path_elements(&[
        header("server", "Fastly"),
        header("x-amz-bucket-region", "us-east-1"),
    ]);
    assert!(has(
        &elements,
        &PathElementRole::OriginService,
        "s3-compatible-object-storage"
    ));
    assert!(!has(&elements, &PathElementRole::OriginService, "aws-s3"));
    assert!(has(&elements, &PathElementRole::EdgeProvider, "fastly"));
}

#[test]
fn amazon_s3_requires_an_aws_specific_server_marker() {
    let elements = detect_path_elements(&[header("server", "AmazonS3")]);
    assert!(has(&elements, &PathElementRole::OriginService, "aws-s3"));
}

#[test]
fn uploadserver_is_implementation_not_gfe_or_gcs_by_itself() {
    let elements = detect_path_elements(&[header("server", "UploadServer")]);
    assert!(has(
        &elements,
        &PathElementRole::ServerImplementation,
        "google-uploadserver"
    ));
    assert!(!has(
        &elements,
        &PathElementRole::EdgeProvider,
        "google-gfe"
    ));
    assert!(!has(
        &elements,
        &PathElementRole::OriginService,
        "google-cloud-storage"
    ));
}

#[test]
fn storage_origins_use_service_specific_response_metadata() {
    for (headers, product) in [
        (
            vec![header("x-goog-storage-class", "STANDARD")],
            "google-cloud-storage",
        ),
        (
            vec![header("x-ms-blob-type", "BlockBlob")],
            "azure-blob-storage",
        ),
        (vec![header("x-bz-file-id", "4_zopaque")], "backblaze-b2"),
    ] {
        let elements = detect_path_elements(&headers);
        assert!(has(&elements, &PathElementRole::OriginService, product));
    }
}

#[test]
fn documented_platform_markers_can_coexist_with_outer_edges() {
    let elements = detect_path_elements(&[
        header("server", "cloudflare"),
        header("x-pantheon-styx-hostname", "styx-fe1-a"),
        header("x-ah-environment", "prod"),
        header("via", "1.1 vegur, 1.1 opaque.cloudfront.net (CloudFront)"),
    ]);
    assert!(has(&elements, &PathElementRole::EdgeProvider, "cloudflare"));
    assert!(has(
        &elements,
        &PathElementRole::EdgeProvider,
        "aws-cloudfront"
    ));
    assert!(has(
        &elements,
        &PathElementRole::ApplicationPlatform,
        "pantheon"
    ));
    assert!(has(
        &elements,
        &PathElementRole::ApplicationPlatform,
        "acquia-cloud-platform"
    ));
    assert!(has(
        &elements,
        &PathElementRole::ApplicationPlatform,
        "heroku"
    ));
}

#[test]
fn gravitee_and_tyk_use_documented_gateway_markers() {
    let gravitee = detect_path_elements(&[header("x-gravitee-request-id", "opaque")]);
    assert!(has(&gravitee, &PathElementRole::ApiGateway, "gravitee"));

    let tyk = detect_path_elements(&[header("x-generator", "tyk.io")]);
    assert!(has(&tyk, &PathElementRole::ApiGateway, "tyk"));
}

#[test]
fn aws_waf_token_cookie_is_waf_participation() {
    let elements =
        detect_path_elements(&[header("set-cookie", "aws-waf-token=opaque; Path=/; Secure")]);
    assert!(has(&elements, &PathElementRole::Waf, "aws-waf"));
}

#[test]
fn explicit_cdn_cache_markers_stay_separate_from_edge_identity() {
    for (headers, product) in [
        (vec![header("cf-cache-status", "HIT")], "cloudflare"),
        (vec![header("x-qc-cache", "hit")], "quic-cloud"),
        (vec![header("x-sucuri-cache", "HIT")], "sucuri"),
        (vec![header("x-vercel-cache", "HIT")], "vercel"),
    ] {
        let elements = detect_path_elements(&headers);
        assert!(has(&elements, &PathElementRole::Cache, product));
    }

    let cloudflare = detect_path_elements(&[header("cf-cache-status", "HIT")]);
    assert!(!has(
        &cloudflare,
        &PathElementRole::EdgeProvider,
        "cloudflare"
    ));
    let quic = detect_path_elements(&[header("x-qc-cache", "hit")]);
    assert!(!has(&quic, &PathElementRole::EdgeProvider, "quic-cloud"));
}

#[test]
fn keycdn_and_quic_cloud_use_product_specific_edge_markers() {
    let keycdn = detect_path_elements(&[
        header("server", "keycdn-engine"),
        header("x-cache", "HIT"),
        header("x-edge-location", "defr"),
    ]);
    assert!(has(&keycdn, &PathElementRole::EdgeProvider, "keycdn"));
    assert!(has(&keycdn, &PathElementRole::Cache, "keycdn"));

    let quic = detect_path_elements(&[header("x-qc-pop", "USDFW1"), header("x-qc-cache", "hit")]);
    assert!(has(&quic, &PathElementRole::EdgeProvider, "quic-cloud"));
    assert!(has(&quic, &PathElementRole::Cache, "quic-cloud"));
}

#[test]
fn google_load_balancer_generated_affinity_cookies_are_explicit() {
    for cookie in ["GCLB=opaque; Path=/", "GCILB=opaque; Path=/"] {
        let elements = detect_path_elements(&[header("set-cookie", cookie)]);
        assert!(has(
            &elements,
            &PathElementRole::LoadBalancer,
            "google-cloud-application-load-balancer"
        ));
    }
}

#[test]
fn azure_arr_affinity_is_load_balancing_family_evidence() {
    for cookie in [
        "ARRAffinity=opaque; Path=/; HttpOnly",
        "ARRAffinitySameSite=opaque; Path=/; SameSite=None; Secure",
    ] {
        let elements = detect_path_elements(&[header("set-cookie", cookie)]);
        assert!(has(
            &elements,
            &PathElementRole::LoadBalancer,
            "azure-arr-affinity"
        ));
        assert!(!has(
            &elements,
            &PathElementRole::ApplicationPlatform,
            "azure-app-service"
        ));
    }
}

#[test]
fn awselb_server_banner_is_alb_participation() {
    let elements = detect_path_elements(&[header("server", "awselb/2.0")]);
    assert!(has(
        &elements,
        &PathElementRole::LoadBalancer,
        "aws-application-load-balancer"
    ));
}

#[test]
fn cloudflare_rate_limit_cookies_are_security_middleware() {
    for cookie in [
        "__cfruid=opaque; Path=/; Secure; HttpOnly",
        "_cfuvid=opaque; Path=/; Secure; HttpOnly",
    ] {
        let elements = detect_path_elements(&[header("set-cookie", cookie)]);
        assert!(has(
            &elements,
            &PathElementRole::SecurityMiddleware,
            "cloudflare-rate-limiting"
        ));
    }
}

#[test]
fn identity_aware_proxy_markers_are_first_class_path_elements() {
    let iap = detect_path_elements(&[header("x-goog-iap-generated-response", "true")]);
    assert!(has(
        &iap,
        &PathElementRole::IdentityProxy,
        "google-cloud-iap"
    ));

    let access = detect_path_elements(&[header(
        "set-cookie",
        "CF_Authorization=opaque; Path=/; Secure; HttpOnly",
    )]);
    assert!(has(
        &access,
        &PathElementRole::IdentityProxy,
        "cloudflare-access"
    ));
}

#[test]
fn waiting_rooms_are_traffic_management_not_generic_security() {
    let cloudflare = detect_path_elements(&[header(
        "set-cookie",
        "__cfwaitingroom_shop=opaque; Path=/; Secure",
    )]);
    assert!(has(
        &cloudflare,
        &PathElementRole::TrafficManagement,
        "cloudflare-waiting-room"
    ));

    for cookie in [
        "QueueITAccepted-SDFrts345E-V3_event42=opaque; Path=/; Secure",
        "Queue-it-visitorsession=opaque; Path=/; Secure",
    ] {
        let queueit = detect_path_elements(&[header("set-cookie", cookie)]);
        assert!(has(
            &queueit,
            &PathElementRole::TrafficManagement,
            "queue-it"
        ));
    }
}

#[test]
fn alb_auth_cookie_identifies_both_alb_and_auth_middleware() {
    let elements = detect_path_elements(&[header(
        "set-cookie",
        "AWSELBAuthSessionCookie-0=opaque; Path=/; Secure; HttpOnly",
    )]);
    assert!(has(
        &elements,
        &PathElementRole::LoadBalancer,
        "aws-application-load-balancer"
    ));
    assert!(has(
        &elements,
        &PathElementRole::SecurityMiddleware,
        "aws-alb-authentication"
    ));
}

#[test]
fn minio_marker_distinguishes_minio_from_generic_s3_compatibility() {
    let elements = detect_path_elements(&[
        header(
            "x-minio-deployment-id",
            "00000000-0000-0000-0000-000000000000",
        ),
        header("x-amz-bucket-region", "us-east-1"),
    ]);
    assert!(has(&elements, &PathElementRole::OriginService, "minio"));
    assert!(has(
        &elements,
        &PathElementRole::OriginService,
        "s3-compatible-object-storage"
    ));
    assert!(!has(&elements, &PathElementRole::OriginService, "aws-s3"));
}

#[test]
fn cdn77_separates_edge_and_cache_participation() {
    let elements = detect_path_elements(&[
        header("x-77-pop", "pragueCZ"),
        header("x-77-cache", "HIT"),
        header("x-77-age", "10"),
    ]);
    assert!(has(&elements, &PathElementRole::EdgeProvider, "cdn77"));
    assert!(has(&elements, &PathElementRole::Cache, "cdn77"));

    let cache_only = detect_path_elements(&[header("x-77-cache", "MISS")]);
    assert!(has(&cache_only, &PathElementRole::Cache, "cdn77"));
    assert!(!has(&cache_only, &PathElementRole::EdgeProvider, "cdn77"));
}

#[test]
fn oracle_lb_default_cookie_is_load_balancer_evidence() {
    let elements = detect_path_elements(&[header(
        "set-cookie",
        "X-Oracle-BMC-LBS-Route=opaque; Path=/; HttpOnly",
    )]);
    assert!(has(
        &elements,
        &PathElementRole::LoadBalancer,
        "oracle-cloud-load-balancer"
    ));
}

#[test]
fn identity_proxy_defaults_are_product_specific_positive_markers() {
    for (headers, product) in [
        (
            vec![header("set-cookie", "_oauth2_proxy=opaque; Path=/; Secure")],
            "oauth2-proxy",
        ),
        (
            vec![header(
                "set-cookie",
                "_oauth2_proxy_1=opaque; Path=/; Secure",
            )],
            "oauth2-proxy",
        ),
        (
            vec![header(
                "set-cookie",
                "authelia_session=opaque; Path=/; Secure",
            )],
            "authelia",
        ),
        (
            vec![header(
                "location",
                "/outpost.goauthentik.io/start?rd=https%3A%2F%2Fapp.example%2F",
            )],
            "authentik",
        ),
    ] {
        let elements = detect_path_elements(&headers);
        assert!(has(&elements, &PathElementRole::IdentityProxy, product));
    }
}

#[test]
fn tencent_edgeone_separates_edge_and_cache_participation() {
    let elements = detect_path_elements(&[
        header("server", "TencentEdgeOne"),
        header("eo-log-uuid", "4105283880544427145"),
        header("eo-cache-status", "HIT"),
    ]);
    assert!(has(
        &elements,
        &PathElementRole::EdgeProvider,
        "tencent-edgeone"
    ));
    assert!(has(&elements, &PathElementRole::Cache, "tencent-edgeone"));

    let cache_only = detect_path_elements(&[header("eo-cache-status", "MISS")]);
    assert!(has(&cache_only, &PathElementRole::Cache, "tencent-edgeone"));
    assert!(!has(
        &cache_only,
        &PathElementRole::EdgeProvider,
        "tencent-edgeone"
    ));
}

#[test]
fn alibaba_edge_family_does_not_overclaim_cdn_from_eagleid() {
    let edge_only = detect_path_elements(&[
        header("server", "ESA"),
        header("eagleid", "2b6db2b917931999999377346e"),
    ]);
    assert!(has(
        &edge_only,
        &PathElementRole::EdgeProvider,
        "alibaba-cloud-edge"
    ));
    assert!(!has(
        &edge_only,
        &PathElementRole::Cache,
        "alibaba-cloud-cdn"
    ));

    let cdn = detect_path_elements(&[
        header("eagleid", "a3b5fea717932000007425309e"),
        header("x-cache", "HIT TCP_MEM_HIT dirn:-2:-2"),
        header("x-swift-savetime", "Wed, 28 Oct 2026 15:05:11 GMT"),
        header("x-swift-cachetime", "113"),
        header("ali-swift-global-savetime", "1793199911"),
    ]);
    assert!(has(
        &cdn,
        &PathElementRole::EdgeProvider,
        "alibaba-cloud-edge"
    ));
    assert!(has(&cdn, &PathElementRole::Cache, "alibaba-cloud-cdn"));

    let generic_x_cache = detect_path_elements(&[header("x-cache", "HIT")]);
    assert!(
        !generic_x_cache
            .iter()
            .any(|element| element.product.starts_with("alibaba-cloud"))
    );
}

#[test]
fn path_v7_documented_response_markers_are_role_specific() {
    for (name, value, role, product) in [
        (
            "x-msedge-ref",
            "Ref A: abc Ref B: WAW Ref C: 2026-10-31T00:00:00Z",
            PathElementRole::ApplicationPlatform,
            "azure-front-door",
        ),
        (
            "x-railway-request-id",
            "8ef7494f-2677-4f69-bd30-a6f48e18b04c",
            PathElementRole::ApplicationPlatform,
            "railway",
        ),
        (
            "x-github-request-id",
            "1C73:26D4:E2E500:1EF78F4:62EC2479",
            PathElementRole::ApplicationPlatform,
            "github",
        ),
        (
            "x-guploader-uploadid",
            "ADPycdv-example",
            PathElementRole::OriginService,
            "google-cloud-storage",
        ),
        (
            "x-goog-stored-content-length",
            "350",
            PathElementRole::OriginService,
            "google-cloud-storage",
        ),
        (
            "x-goog-stored-content-encoding",
            "identity",
            PathElementRole::OriginService,
            "google-cloud-storage",
        ),
        (
            "x-ms-access-tier",
            "Hot",
            PathElementRole::OriginService,
            "azure-blob-storage",
        ),
        (
            "x-oss-request-id",
            "57ABD896CCB80C3669550000",
            PathElementRole::OriginService,
            "alibaba-oss",
        ),
        (
            "akamai-cache-status",
            "Miss from child, Hit from parent",
            PathElementRole::Cache,
            "akamai",
        ),
        (
            "x-litespeed-cache",
            "hit",
            PathElementRole::Cache,
            "litespeed",
        ),
        ("x-lsadc-cache", "miss", PathElementRole::Cache, "litespeed"),
        (
            "fastly-io-info",
            "ifsz=108501 idim=827x788 ifmt=jpeg ofsz=13066 odim=300x286 ofmt=jpeg",
            PathElementRole::Cache,
            "fastly",
        ),
        ("fastly-stats", "io=1", PathElementRole::Cache, "fastly"),
        (
            "fastly-io-warning",
            "example",
            PathElementRole::Cache,
            "fastly",
        ),
        (
            "fastly-io-error",
            "example",
            PathElementRole::Cache,
            "fastly",
        ),
        (
            "x-ioriver",
            "Fastly",
            PathElementRole::TrafficManagement,
            "ioriver",
        ),
    ] {
        let elements = detect_path_elements(&[header(name, value)]);
        assert!(
            has(&elements, role.clone(), product),
            "{name} should identify {role:?}:{product}; got {elements:?}"
        );
    }
}

#[test]
fn hostinger_request_and_cache_headers_are_separate_roles() {
    let request_only =
        detect_path_elements(&[header("x-hcdn-request-id", "7f3a1c-example-us-phx-edge2")]);
    assert!(has(
        &request_only,
        &PathElementRole::EdgeProvider,
        "hostinger-cdn"
    ));
    assert!(!has(
        &request_only,
        &PathElementRole::Cache,
        "hostinger-cdn"
    ));

    let cache_only = detect_path_elements(&[header("x-hcdn-cache-status", "HIT")]);
    assert!(has(&cache_only, &PathElementRole::Cache, "hostinger-cdn"));
    assert!(!has(
        &cache_only,
        &PathElementRole::EdgeProvider,
        "hostinger-cdn"
    ));
}

#[test]
fn current_heroku_router_via_is_platform_evidence() {
    let elements = detect_path_elements(&[header("via", "2.0 heroku-router")]);
    assert!(has(
        &elements,
        &PathElementRole::ApplicationPlatform,
        "heroku"
    ));
    assert!(!has(&elements, &PathElementRole::EdgeProvider, "heroku"));
}

#[test]
fn alibaba_oss_server_banner_is_origin_evidence() {
    let elements = detect_path_elements(&[header("server", "AliyunOSS")]);
    assert!(has(
        &elements,
        &PathElementRole::OriginService,
        "alibaba-oss"
    ));
    assert!(!has(
        &elements,
        &PathElementRole::EdgeProvider,
        "alibaba-cloud-edge"
    ));
}

#[test]
fn path_v7_composition_keeps_independent_roles() {
    let alibaba_behind_akamai = detect_path_elements(&[
        header("x-oss-request-id", "57ABD896CCB80C3669550000"),
        header("akamai-cache-status", "Hit from child"),
    ]);
    assert!(has(
        &alibaba_behind_akamai,
        &PathElementRole::OriginService,
        "alibaba-oss"
    ));
    assert!(has(
        &alibaba_behind_akamai,
        &PathElementRole::Cache,
        "akamai"
    ));
    assert!(!has(
        &alibaba_behind_akamai,
        &PathElementRole::EdgeProvider,
        "akamai"
    ));

    let hostinger_and_litespeed = detect_path_elements(&[
        header("x-hcdn-request-id", "7f3a1c-example-us-phx-edge2"),
        header("x-hcdn-cache-status", "MISS"),
        header("x-litespeed-cache", "hit"),
    ]);
    assert!(has(
        &hostinger_and_litespeed,
        &PathElementRole::EdgeProvider,
        "hostinger-cdn"
    ));
    assert!(has(
        &hostinger_and_litespeed,
        &PathElementRole::Cache,
        "hostinger-cdn"
    ));
    assert!(has(
        &hostinger_and_litespeed,
        &PathElementRole::Cache,
        "litespeed"
    ));

    let ioriver_on_fastly = detect_path_elements(&[
        header("x-ioriver", "Fastly"),
        header("fastly-stats", "io=1"),
        header("via", "1.1 varnish, 1.1 varnish"),
    ]);
    assert!(has(
        &ioriver_on_fastly,
        &PathElementRole::TrafficManagement,
        "ioriver"
    ));
    assert!(has(&ioriver_on_fastly, &PathElementRole::Cache, "fastly"));
    assert!(has(&ioriver_on_fastly, &PathElementRole::Cache, "varnish"));
    assert!(!has(
        &ioriver_on_fastly,
        &PathElementRole::EdgeProvider,
        "ioriver"
    ));
}

#[test]
fn azure_front_door_platform_can_coexist_with_akamai_edge() {
    let elements = detect_path_elements(&[
        header(
            "x-msedge-ref",
            "Ref A: abc Ref B: WAW Ref C: 2026-10-31T00:00:00Z",
        ),
        header("akamai-grn", "0.25313217.1562625611.27bb4bb"),
    ]);
    assert!(has(
        &elements,
        &PathElementRole::ApplicationPlatform,
        "azure-front-door"
    ));
    assert!(has(&elements, &PathElementRole::EdgeProvider, "akamai"));
    assert!(!has(
        &elements,
        &PathElementRole::EdgeProvider,
        "azure-front-door"
    ));
}

#[test]
fn heroku_vercel_cloudflare_stack_is_not_collapsed() {
    let elements = detect_path_elements(&[
        header("server", "cloudflare"),
        header("cf-ray", "abc-WAW"),
        header("cf-cache-status", "HIT"),
        header("via", "2.0 heroku-router"),
        header("x-vercel-id", "iad1::example"),
        header("x-vercel-cache", "HIT"),
    ]);
    assert!(has(&elements, &PathElementRole::EdgeProvider, "cloudflare"));
    assert!(has(&elements, &PathElementRole::Cache, "cloudflare"));
    assert!(has(
        &elements,
        &PathElementRole::ApplicationPlatform,
        "heroku"
    ));
    assert!(has(
        &elements,
        &PathElementRole::ApplicationPlatform,
        "vercel"
    ));
    assert!(has(&elements, &PathElementRole::Cache, "vercel"));
}

#[test]
fn aws_s3_extended_request_id_pair_survives_outer_proxies() {
    let elements = detect_path_elements(&[
        header(
            "x-amz-id-2",
            "a+zm50vDJH3LLmCiXvwEo0u0PtPS/qCJaBvB2ZMH9dzyzTiJhiLZkBFFoRfsPfOKztUKT/garCI=",
        ),
        header("x-amz-request-id", "N4NMN0MJ4VDFZMX9"),
        header("server", "cloudflare"),
        header("cf-ray", "abc-WAW"),
    ]);
    assert!(has(&elements, &PathElementRole::OriginService, "aws-s3"));
    assert!(has(&elements, &PathElementRole::EdgeProvider, "cloudflare"));
}

#[test]
fn s3_compatible_extended_request_id_shapes_do_not_claim_aws() {
    for (request_id, extended_id) in [
        (
            "txg397acb87dde44403ac77-006ac6f50a",
            "txg397acb87dde44403ac77-006ac6f50a",
        ),
        (
            "0000019E8C51E6BB902181239E836E95",
            "36AAAQAAEAABAAAQAAEAABAAAQAAEAABAAAaI=AAAAAAAAAAAAAAAAAAAAAAAAAA",
        ),
        (
            "B02889FC63D7597E:B",
            "YSC0qr7xP5QNv6bUTi6VvDvDF+43podMdekYJn0T7KVlRGYrtWrvk8Ey2jHePl2angkVZ95HEPmv",
        ),
        (
            "e3ddd76a-16a3-457b-837e-0c900c65c561",
            "e3ddd76a-16a3-457b-837e-0c900c65c561",
        ),
    ] {
        let elements = detect_path_elements(&[
            header("x-amz-id-2", extended_id),
            header("x-amz-request-id", request_id),
        ]);
        assert!(
            !has(&elements, &PathElementRole::OriginService, "aws-s3"),
            "compatible request-id shape {request_id:?} must not claim AWS"
        );
    }
}

#[test]
fn kinsta_platform_and_site_cache_are_distinct_from_cloudflare_edge_cache() {
    let platform_only = detect_path_elements(&[
        header("ki-cache-type", "Edge"),
        header("ki-cf-cache-status", "HIT"),
    ]);
    assert!(has(
        &platform_only,
        &PathElementRole::ApplicationPlatform,
        "kinsta"
    ));
    assert!(!has(&platform_only, &PathElementRole::Cache, "kinsta"));
    assert!(!has(
        &platform_only,
        &PathElementRole::EdgeProvider,
        "kinsta"
    ));
    let full_stack = detect_path_elements(&[
        header("server", "cloudflare"),
        header("cf-ray", "abc-WAW"),
        header("cf-cache-status", "DYNAMIC"),
        header("ki-cache-type", "Edge"),
        header("ki-cf-cache-status", "HIT"),
        header("x-kinsta-cache", "HIT"),
    ]);
    assert!(has(
        &full_stack,
        &PathElementRole::ApplicationPlatform,
        "kinsta"
    ));
    assert!(has(&full_stack, &PathElementRole::Cache, "kinsta"));
    assert!(has(
        &full_stack,
        &PathElementRole::EdgeProvider,
        "cloudflare"
    ));
    assert!(has(&full_stack, &PathElementRole::Cache, "cloudflare"));
}

#[test]
fn kinsta_site_cache_header_is_also_platform_provenance() {
    let elements = detect_path_elements(&[header("x-kinsta-cache", "HIT")]);
    assert!(has(
        &elements,
        &PathElementRole::ApplicationPlatform,
        "kinsta"
    ));
    assert!(has(&elements, &PathElementRole::Cache, "kinsta"));
}

#[test]
fn undocumented_ki_edge_header_alone_is_not_kinsta_provenance() {
    let elements = detect_path_elements(&[header("ki-edge", "v=28.6.0;mv=99.9.9")]);
    assert!(!elements.iter().any(|element| element.product == "kinsta"));
}

#[test]
fn wix_request_id_is_platform_provenance_not_outer_edge() {
    let elements =
        detect_path_elements(&[header("x-wix-request-id", "1790856103.75865081988264117")]);
    assert!(has(&elements, &PathElementRole::ApplicationPlatform, "wix"));
    assert!(!has(&elements, &PathElementRole::EdgeProvider, "wix"));
}

#[test]
fn wix_platform_survives_independent_google_and_cloudflare_layers() {
    let elements = detect_path_elements(&[
        header("x-wix-request-id", "1790856103.75865081988264117"),
        header("via", "1.1 google"),
        header("server", "cloudflare"),
        header("cf-cache-status", "DYNAMIC"),
    ]);
    assert!(has(&elements, &PathElementRole::ApplicationPlatform, "wix"));
    assert!(has(
        &elements,
        &PathElementRole::LoadBalancer,
        "google-cloud-application-load-balancer"
    ));
    assert!(has(&elements, &PathElementRole::EdgeProvider, "cloudflare"));
    assert!(has(&elements, &PathElementRole::Cache, "cloudflare"));
}

#[test]
fn generic_wix_seen_by_header_alone_is_not_platform_provenance() {
    let elements = detect_path_elements(&[header("x-seen-by", "opaque")]);
    assert!(!elements.iter().any(|element| element.product == "wix"));
}

#[test]
fn digitalocean_cdn_uuid_alone_is_not_response_provenance() {
    let elements = detect_path_elements(&[header(
        "x-do-cdn-uuid",
        "c8063128-f66d-45a8-add2-52067ba224c3",
    )]);
    assert!(
        !elements
            .iter()
            .any(|element| element.product.starts_with("digitalocean"))
    );
}

#[test]
fn hubspot_internal_headers_alone_are_not_response_provenance() {
    let elements = detect_path_elements(&[
        header("x-hs-portal-id", "449964"),
        header("x-hs-cfworker-meta", r#"{"resolver":"HubFsResolver"}"#),
        header(
            "x-hubspot-correlation-id",
            "01a11929-2fd9-7e47-95f7-f1b4a63ad068",
        ),
    ]);
    assert!(!elements.iter().any(|element| element.product == "hubspot"));
}

#[test]
fn imgix_response_headers_alone_are_not_response_provenance() {
    let elements = detect_path_elements(&[
        header("server", "imgix"),
        header("x-imgix-id", "deadbeefcafebabe"),
        header("x-imgix-cache", "HIT"),
        header("x-imgix-served-by", "cache-waw18737-WAW"),
    ]);
    assert!(!elements.iter().any(|element| element.product == "imgix"));
}

#[test]
fn webflow_internal_headers_alone_are_not_response_provenance() {
    let elements = detect_path_elements(&[
        header("x-wf-region", "us-east-1"),
        header("x-lambda-id", "f3ac527e-c08c-4971-9f2c-67b737227c7b"),
    ]);
    assert!(!elements.iter().any(|element| element.product == "webflow"));
}

#[test]
fn shopify_internal_headers_alone_are_not_response_provenance() {
    let elements = detect_path_elements(&[
        header("x-shopify-location", "gcp-us-central1"),
        header("shopify-complexity-score", "123"),
        header("x-shopify-gclb-trace-timing", "example"),
    ]);
    assert!(!elements.iter().any(|element| element.product == "shopify"));
}

#[test]
fn intercom_version_header_alone_is_not_response_provenance() {
    let elements = detect_path_elements(&[header(
        "x-intercom-version",
        "dc4c0110e2ce72b23e297944b68921213a1f6fe8",
    )]);
    assert!(!elements.iter().any(|element| element.product == "intercom"));
}

#[test]
fn ovh_iplb_pair_is_preserved_load_balancer_evidence_not_outer_edge() {
    let headers = [
        header("Server", "cloudflare"),
        header("CF-Ray", "a40ea4d2-FRA"),
        header(
            "X-IPLB-Request-ID",
            "6CA2F251:3D98_8E2C8CEA:0050_6AABEA91_54BE478:7EDD3",
        ),
        header("x-iplb-instance", "62624"),
    ];
    let elements = detect_path_elements(&headers);
    assert!(has(&elements, &PathElementRole::EdgeProvider, "cloudflare"));
    assert!(has(&elements, &PathElementRole::LoadBalancer, "ovh-iplb"));
    assert!(!has(&elements, &PathElementRole::EdgeProvider, "ovh-iplb"));
    let ovh = elements
        .iter()
        .find(|element| element.product == "ovh-iplb")
        .unwrap();
    assert_eq!(ovh.evidence, ["headers:x-iplb-request-id+x-iplb-instance"]);

    for incomplete in [
        vec![headers[2].clone()],
        vec![headers[3].clone()],
        vec![headers[2].clone(), header("x-iplb-instance", "")],
        vec![header("x-iplb-request-id", " "), headers[3].clone()],
    ] {
        assert!(!has(
            &detect_path_elements(&incomplete),
            &PathElementRole::LoadBalancer,
            "ovh-iplb"
        ));
    }
}

#[test]
fn tencent_cos_request_id_survives_outer_edge_and_api_gateway() {
    let elements = detect_path_elements(&[
        header("Server", "APISIX/3.16"),
        header("cf-ray", "a40ea4d2-FRA"),
        header(
            "X-Cos-Request-Id",
            "NmE5ZTY5ODlfNGEzZDcyNjRfMTYzOGVfMTgzZTM1ZGE=",
        ),
        header("x-cos-hash-crc64ecma", "663148330243063913"),
    ]);
    assert!(has(&elements, &PathElementRole::EdgeProvider, "cloudflare"));
    assert!(has(
        &elements,
        &PathElementRole::ApiGateway,
        "apache-apisix"
    ));
    assert!(has(
        &elements,
        &PathElementRole::OriginService,
        "tencent-cos"
    ));
    assert!(!has(
        &elements,
        &PathElementRole::EdgeProvider,
        "tencent-cos"
    ));

    for headers in [
        vec![header(
            "X-Cos-Request-Id",
            "NmE5ZTY5ODlfNGEzZDcyNjRfMTYzOGVfMTgzZTM1ZGE=",
        )],
        vec![header("Server", "tencent-cos")],
    ] {
        assert!(has(
            &detect_path_elements(&headers),
            &PathElementRole::OriginService,
            "tencent-cos"
        ));
    }
    for headers in [
        vec![header("x-cos-hash-crc64ecma", "663148330243063913")],
        vec![header("x-cos-request-id", "  ")],
        vec![header("Server", "tencent-ci")],
        vec![header("Server", "some-tencent-cos-proxy")],
    ] {
        assert!(!has(
            &detect_path_elements(&headers),
            &PathElementRole::OriginService,
            "tencent-cos"
        ));
    }
}

#[test]
fn arc_xp_support_ids_are_platform_evidence_not_cdn_identity() {
    let elements = detect_path_elements(&[
        header("Server", "cloudflare"),
        header("X-Arc-Request-Id", "0.253c5168.1792763786.41f6479"),
        header(
            "X-Arc-Pb-Request-Id",
            "141bc1d8-f357-492e-be4b-ead1f566f983",
        ),
        header("X-Arc-TTL", "31536000"),
    ]);
    assert!(has(&elements, &PathElementRole::EdgeProvider, "cloudflare"));
    assert!(has(
        &elements,
        &PathElementRole::ApplicationPlatform,
        "arc-xp"
    ));
    assert_eq!(
        elements
            .iter()
            .filter(|element| element.product == "arc-xp")
            .count(),
        1
    );
    assert!(!has(&elements, &PathElementRole::EdgeProvider, "arc-xp"));

    assert!(has(
        &detect_path_elements(&[header(
            "x-arc-pb-request-id",
            "392a0a3a-20b4-4126-9d14-efe921f5250f"
        )]),
        PathElementRole::ApplicationPlatform,
        "arc-xp"
    ));
    for headers in [
        vec![header("x-arc-ttl", "-1")],
        vec![header("x-arc-request-id", "")],
        vec![header("x-arc-pb-request-id", " \t")],
        vec![header("x-arc-trace-id", "opaque")],
    ] {
        assert!(!has(
            &detect_path_elements(&headers),
            &PathElementRole::ApplicationPlatform,
            "arc-xp"
        ));
    }
}

#[test]
fn bytedance_cache_trace_tag_coexists_with_akamai_without_outer_vote() {
    let elements = detect_path_elements(&[
        header("X-Akamai-Request-Id", "931952a"),
        header("x-tt-trace-tag", "id=16;cdn-cache=hit;type=static"),
    ]);
    assert!(has(&elements, &PathElementRole::EdgeProvider, "akamai"));
    assert!(has(&elements, &PathElementRole::Cache, "bytedance-cdn"));
    assert!(!has(
        &elements,
        &PathElementRole::EdgeProvider,
        "bytedance-cdn"
    ));
    let cdn = elements
        .iter()
        .find(|element| element.product == "bytedance-cdn")
        .unwrap();
    assert_eq!(cdn.evidence, ["header:x-tt-trace-tag:cdn-cache"]);

    for value in [
        "id=16;cdn-cache=miss;type=dyn",
        "id=00; CDN-CACHE = bypass",
        "cdn-cache=hit",
    ] {
        let elements = detect_path_elements(&[header("X-Tt-Trace-Tag", value)]);
        assert!(has(&elements, &PathElementRole::Cache, "bytedance-cdn"));
    }
}

#[test]
fn bytedance_cache_status_is_independent_of_trace_tag_and_preserves_composition() {
    for value in ["TCP_HIT", "TCP_MISS", "TCP_MISS,TCP_HIT", "NEW_CDN_STATE"] {
        let elements = detect_path_elements(&[header("X-Bdcdn-Cache-Status", value)]);
        assert!(has(&elements, &PathElementRole::Cache, "bytedance-cdn"));
        assert!(!has(
            &elements,
            &PathElementRole::EdgeProvider,
            "bytedance-cdn"
        ));
    }

    let elements = detect_path_elements(&[
        header("Server", "Byte-nginx"),
        header("X-Bdcdn-Cache-Status", "TCP_HIT"),
        header("x-response-cache", "edge_hit"),
        header("x-tt-trace-tag", "id=5"),
    ]);
    assert!(has(&elements, &PathElementRole::Cache, "bytedance-cdn"));
    assert_eq!(
        elements
            .iter()
            .filter(|element| element.product == "bytedance-cdn")
            .count(),
        1
    );
}

#[test]
fn unrelated_or_incomplete_bytedance_fields_do_not_imply_cache_participation() {
    for headers in [
        vec![header("x-tt-trace-tag", "id=5")],
        vec![header("x-tt-trace-tag", "id=31")],
        vec![header("x-tt-trace-tag", "id=16;cdn-cache=")],
        vec![header("x-tt-trace-tag", "id=16;not-cdn-cache=hit")],
        vec![header("x-tt-trace-host", "opaque")],
        vec![header("x-tt-trace-id", "opaque")],
        vec![header("x-response-cache", "edge_hit")],
        vec![header("Server", "Byte-nginx")],
        vec![header("x-bdcdn-cache-status", " ")],
    ] {
        assert!(!has(
            &detect_path_elements(&headers),
            &PathElementRole::Cache,
            "bytedance-cdn"
        ));
    }
}

#[test]
fn volc_dcdn_banner_and_server_timing_identify_cache_without_trace_tag_cache_field() {
    let elements = detect_path_elements(&[
        header("Server", "Volc-DCDN"),
        header(
            "Server-Timing",
            "inner; dur=513, cdn-cache;desc=MISS, origin;dur=625, edge;dur=0",
        ),
        header("X-Tt-Trace-Tag", "id=31"),
    ]);
    assert!(has(&elements, &PathElementRole::Cache, "bytedance-cdn"));
    assert!(!has(
        &elements,
        &PathElementRole::EdgeProvider,
        "bytedance-cdn"
    ));
    let cache = elements
        .iter()
        .find(|element| element.product == "bytedance-cdn")
        .unwrap();
    assert_eq!(
        cache.evidence,
        ["headers:server=volc-dcdn+server-timing:cdn-cache"]
    );

    let quoted_description = detect_path_elements(&[
        header("server", "volc-dcdn"),
        header(
            "server-timing",
            r#"edge;desc="inner, proxy";dur=1, CDN-CACHE;desc="HIT";dur=2"#,
        ),
    ]);
    assert!(has(
        &quoted_description,
        &PathElementRole::Cache,
        "bytedance-cdn"
    ));

    for headers in [
        vec![header("server", "volc-dcdn")],
        vec![header("server-timing", "cdn-cache;desc=MISS")],
        vec![
            header("server", "nginx"),
            header("server-timing", "cdn-cache;desc=MISS"),
        ],
        vec![
            header("server", "volc-dcdn"),
            header("server-timing", r#"edge;desc="fake,cdn-cache;desc=HIT""#),
        ],
        vec![
            header("server", "volc-dcdn"),
            header("server-timing", "other-cdn-cache;desc=MISS"),
        ],
    ] {
        assert!(!has(
            &detect_path_elements(&headers),
            &PathElementRole::Cache,
            "bytedance-cdn"
        ));
    }
}

#[test]
fn future_publishing_internal_headers_preserve_fastly_varnish_and_cache_layers() {
    let elements = detect_path_elements(&[
        header("via", "1.1 varnish, 1.1 varnish"),
        header("x-timer", "S1791420568.860304,VS0,VE11"),
        header("x-ftr-backend", "varnish-leopard"),
        header("x-ftr-backend-server", "vanilla-leopard-http-cache-prod-01"),
        header("x-ftr-balancer", "vanilla-mochi-http-haproxy-prod-2"),
        header("x-ftr-request-id", "d59b48cf-26f5-400f-9d85-7179cbb0a8d7"),
        header("x-ftr-cache-status", "MISS HIT"),
    ]);
    for (role, product) in [
        (PathElementRole::ApplicationPlatform, "future-publishing"),
        (PathElementRole::Cache, "future-publishing"),
        (PathElementRole::Cache, "varnish"),
        (PathElementRole::Cache, "fastly"),
    ] {
        assert!(
            has(&elements, role.clone(), product),
            "missing {role:?} {product}"
        );
    }
    assert!(!has(
        &elements,
        &PathElementRole::EdgeProvider,
        "future-publishing"
    ));
    assert!(!has(
        &elements,
        &PathElementRole::LoadBalancer,
        "future-publishing"
    ));
    assert!(!has(&elements, &PathElementRole::ReverseProxy, "haproxy"));
    let platform = elements
        .iter()
        .find(|item| {
            item.product == "future-publishing" && item.role == PathElementRole::ApplicationPlatform
        })
        .unwrap();
    assert_eq!(platform.evidence, ["headers:x-ftr-backend+x-ftr-balancer"]);
}

#[test]
fn future_publishing_asset_platform_keeps_cloudfront_as_independent_edge() {
    let elements = detect_path_elements(&[
        header("server", "CloudFront"),
        header("x-amz-cf-id", "opaque"),
        header("x-amz-cf-pop", "FRA56-P1"),
        header("x-ftr-backend", "proof-mos-kodiak"),
        header("x-ftr-balancer", "bulk-proxy-prod-02"),
        header("x-ftr-request-id", "opaque"),
        header("x-ftr-backend-server", "sse-prod:kodiak"),
    ]);
    assert!(has(
        &elements,
        &PathElementRole::ApplicationPlatform,
        "future-publishing"
    ));
    assert!(has(
        &elements,
        &PathElementRole::EdgeProvider,
        "aws-cloudfront"
    ));
    assert!(!has(
        &elements,
        &PathElementRole::Cache,
        "future-publishing"
    ));
    assert!(!has(
        &elements,
        &PathElementRole::EdgeProvider,
        "future-publishing"
    ));
}

#[test]
fn future_publishing_cache_status_participation_is_not_a_platform_or_edge_vote() {
    for status in ["HIT", "MISS", "HIT HIT", "MISS HIT", "HIT MISS", "EXPIRED"] {
        let elements = detect_path_elements(&[header("X-Ftr-Cache-Status", status)]);
        assert!(has(&elements, &PathElementRole::Cache, "future-publishing"));
        assert!(!has(
            &elements,
            &PathElementRole::ApplicationPlatform,
            "future-publishing"
        ));
        assert!(!has(
            &elements,
            &PathElementRole::EdgeProvider,
            "future-publishing"
        ));
    }
}

#[test]
fn future_publishing_backend_only_or_incomplete_headers_are_not_platform_evidence() {
    for headers in [
        vec![header(
            "x-ftr-backend",
            "5BlfkaG4nsAHuS3GWP2Bf6--F_gargantuan_events",
        )],
        vec![header(
            "x-ftr-balancer",
            "vanilla-mochi-http-haproxy-prod-1",
        )],
        vec![header("x-ftr-request-id", "opaque")],
        vec![header(
            "x-ftr-backend-server",
            "vanilla-leopard-http-cache-prod-01",
        )],
        vec![
            header("x-ftr-backend", "varnish-leopard"),
            header("x-ftr-balancer", " \t"),
        ],
        vec![
            header("x-ftr-backend", ""),
            header("x-ftr-balancer", "bulk-proxy-prod-02"),
        ],
        vec![
            header("x-ftr-cache-status", "  "),
            header("x-ftr-backend", "varnish-leopard"),
        ],
    ] {
        let elements = detect_path_elements(&headers);
        assert!(!has(
            &elements,
            &PathElementRole::ApplicationPlatform,
            "future-publishing"
        ));
        assert!(!has(
            &elements,
            &PathElementRole::Cache,
            "future-publishing"
        ));
    }
}

#[test]
fn catalog_server_products_are_implementation_only() {
    for (server, product) in [
        ("Kestrel", "kestrel"),
        ("kEsTrEl/1.0", "kestrel"),
        ("gunicorn", "gunicorn"),
        ("gunicorn/19.10.0", "gunicorn"),
        ("Tengine/Aserver", "tengine"),
        ("Jetty(12.1.7)", "jetty"),
        ("Jetty(9.4.35.v20201120)", "jetty"),
        ("Microsoft-HTTPAPI/2.0", "microsoft-httpapi"),
        ("uvicorn", "uvicorn"),
        ("lighttpd/1.4.79", "lighttpd"),
    ] {
        let elements = detect_path_elements(&[header("sErVeR", server)]);
        assert!(
            has(&elements, &PathElementRole::ServerImplementation, product),
            "missing {product} from {server}: {elements:?}"
        );
        assert!(
            !elements
                .iter()
                .any(|element| element.role == PathElementRole::EdgeProvider),
            "server implementation alone is not an edge vote: {server}"
        );
    }
}

#[test]
fn catalog_server_product_parser_handles_multiple_headers_and_comments() {
    let elements = detect_path_elements(&[
        header(
            "Server",
            "ExampleProxy/2.0 (for Kestrel; not a real server)",
        ),
        header("Server", "gunicorn/21.2 Jetty(12.0.3), Uvicorn/0.30"),
        header("Server", "another-product/1.0\r\nlighttpd/1.4.79"),
        header("CF-Ray", "abc123-WAW"),
    ]);
    for product in ["gunicorn", "jetty", "uvicorn", "lighttpd"] {
        assert!(has(
            &elements,
            &PathElementRole::ServerImplementation,
            product
        ));
    }
    assert!(!has(
        &elements,
        &PathElementRole::ServerImplementation,
        "kestrel"
    ));
    assert!(has(&elements, &PathElementRole::EdgeProvider, "cloudflare"));
}

#[test]
fn catalog_server_product_parser_rejects_partial_names_and_malformed_versions() {
    for server in [
        "NotKestrel",
        "kestrelProxy/1.0",
        "kestrel/",
        "kestrel/v1/v2",
        "sample/2 (nested (Kestrel/1.2) comment)",
        "x-gunicorn/1.0",
        "powered-by=gunicorn",
        "JettyServer/1.2",
        "uVicornish/1.0",
        "lighttpd-extended",
        "Microsoft-HTTPAPIextra/2",
    ] {
        let elements = detect_path_elements(&[header("Server", server)]);
        assert!(
            !elements.iter().any(|element| {
                element.role == PathElementRole::ServerImplementation
                    && [
                        "kestrel",
                        "gunicorn",
                        "tengine",
                        "jetty",
                        "microsoft-httpapi",
                        "uvicorn",
                        "lighttpd",
                    ]
                    .contains(&element.product.as_str())
            }),
            "false-positive server product from {server}: {elements:?}"
        );
    }
}

#[test]
fn normalized_multiline_set_cookie_preserves_each_cookie_without_splitting_expires() {
    let elements = detect_path_elements(&[
        header(
            "Set-Cookie",
            "session=opaque; Expires=Wed, 21 Oct 2027 07:28:00 GMT; Path=/\r\n__cf_bm=opaque; Path=/\n\rdatadome=opaque; Expires=Thu, 22 Oct 2027 07:28:00 GMT",
        ),
        header("sEt-CoOkIe", "AWSALB=opaque; Path=/"),
    ]);
    assert!(has(
        &elements,
        &PathElementRole::BotManagement,
        "cloudflare-bot-management"
    ));
    assert!(has(&elements, &PathElementRole::BotManagement, "datadome"));
    assert!(has(
        &elements,
        &PathElementRole::LoadBalancer,
        "aws-application-load-balancer"
    ));
    assert!(!has(&elements, &PathElementRole::Waf, "fortiweb"));
}

#[test]
fn normalized_cookie_parser_ignores_cookie_name_lookalikes_in_values() {
    let elements = detect_path_elements(&[
        header(
            "Set-Cookie",
            "ordinary=__cf_bm=opaque; Expires=Wed, 21 Oct 2027 07:28:00 GMT; Path=/",
        ),
        header("Set-Cookie", "ordinary2=datadome; Path=/"),
    ]);
    assert!(!has(
        &elements,
        &PathElementRole::BotManagement,
        "cloudflare-bot-management"
    ));
    assert!(!has(&elements, &PathElementRole::BotManagement, "datadome"));
}

#[test]
fn ddos_guard_proxy_and_cookie_family_are_security_participation_not_edge() {
    let elements = detect_path_elements(&[
        header("Server", "ddos-guard"),
        header("Set-Cookie", "__ddg8_=opaque; Path=/; Secure"),
        header("Set-Cookie", "__ddg9_=opaque; Path=/"),
        header("Set-Cookie", "__ddg10_=opaque; Path=/"),
    ]);
    let guard = elements
        .iter()
        .find(|element| {
            element.role == PathElementRole::SecurityMiddleware && element.product == "ddos-guard"
        })
        .unwrap();
    assert_eq!(guard.evidence, ["server:ddos-guard", "cookie:__ddg-family"]);
    assert!(!elements.iter().any(|element| {
        element.product == "ddos-guard" && element.role == PathElementRole::EdgeProvider
    }));
    assert!(!has(&elements, &PathElementRole::Waf, "ddos-guard"));
}

#[test]
fn ddos_guard_recognizes_banner_and_cookie_independently_with_explicit_grammar() {
    for server in ["DDOS-GUARD", "ddos-guard/2.0", "proxy/1 ddos-guard"] {
        let elements = detect_path_elements(&[header("Server", server)]);
        assert!(has(
            &elements,
            &PathElementRole::SecurityMiddleware,
            "ddos-guard"
        ));
    }
    for cookie in [
        "__ddg1",
        "__ddg2_",
        "__ddg8_",
        "__ddg9_",
        "__ddg10_",
        "__ddg123_token",
        "__ddgid",
        "__ddgmark",
    ] {
        let elements =
            detect_path_elements(&[header("Set-Cookie", &format!("{cookie}=opaque; Path=/"))]);
        assert!(
            has(
                &elements,
                &PathElementRole::SecurityMiddleware,
                "ddos-guard"
            ),
            "not detected: {cookie}"
        );
        assert!(!has(
            &elements,
            &PathElementRole::EdgeProvider,
            "ddos-guard"
        ));
    }
}

#[test]
fn ddos_guard_lookalikes_do_not_assert_protection() {
    for (name, value) in [
        ("Server", "not-ddos-guard"),
        ("Server", "ddos-guardian"),
        ("Server", "example/1 (ddos-guard)"),
        ("Set-Cookie", "__ddg=opaque; Path=/"),
        ("Set-Cookie", "__ddgfoo=opaque; Path=/"),
        ("Set-Cookie", "__ddg9evil=opaque; Path=/"),
        ("Set-Cookie", "session=__ddg8_=opaque; Path=/"),
        ("Cookie", "__ddg8_=opaque"),
    ] {
        let elements = detect_path_elements(&[header(name, value)]);
        assert!(
            !has(
                &elements,
                &PathElementRole::SecurityMiddleware,
                "ddos-guard"
            ),
            "false-positive {name}: {value}"
        );
    }
}

#[test]
fn flywheel_platform_is_distinct_from_outer_cloudflare_and_fastly() {
    let elements = detect_path_elements(&[
        header("Server", "cloudflare"),
        header("Cf-Ray", "a4f19422ddb5bfe4-WAW"),
        header("X-FW-Serve", "TRUE"),
        header("X-FW-Server", "Flywheel/5.1.0"),
        header("Via", "1.1 varnish"),
        header("X-Timer", "S1791420568.860304,VS0,VE11"),
    ]);
    assert!(has(
        &elements,
        &PathElementRole::ApplicationPlatform,
        "flywheel"
    ));
    assert!(has(&elements, &PathElementRole::EdgeProvider, "cloudflare"));
    assert!(has(&elements, &PathElementRole::Cache, "varnish"));
    assert!(has(&elements, &PathElementRole::Cache, "fastly"));
    assert!(!has(&elements, &PathElementRole::EdgeProvider, "flywheel"));
}

#[test]
fn flywheel_requires_both_product_specific_and_serving_headers() {
    for headers in [
        vec![header("x-fw-serve", "TRUE")],
        vec![header("x-fw-server", "Flywheel/5.1.0")],
        vec![header("Server", "Flywheel/5.1.0")],
        vec![
            header("x-fw-server", "Flywheel/5.1.0"),
            header("x-fw-serve", "   "),
        ],
        vec![
            header("x-fw-server", "NotFlywheel/5.1.0"),
            header("x-fw-serve", "TRUE"),
        ],
        vec![
            header("x-fw-server", "example/1.0 (Flywheel/5.1.0)"),
            header("x-fw-serve", "TRUE"),
        ],
        vec![
            header("x-fw-server", "Flywheel/"),
            header("x-fw-serve", "TRUE"),
        ],
    ] {
        let elements = detect_path_elements(&headers);
        assert!(
            !has(&elements, &PathElementRole::ApplicationPlatform, "flywheel"),
            "unverified platform: {headers:?}"
        );
    }
    for product in ["Flywheel/5.1.0", "flywheel/6.0", "FLYWHEEL"] {
        let elements =
            detect_path_elements(&[header("X-FW-Server", product), header("X-FW-Serve", "TRUE")]);
        assert!(has(
            &elements,
            &PathElementRole::ApplicationPlatform,
            "flywheel"
        ));
    }
}

#[test]
fn huawei_cloud_waf_documented_response_cookies_are_independent() {
    for cookie in ["HWWAFSESID", "HWWAFSESTIME"] {
        let elements =
            detect_path_elements(&[header("Set-Cookie", &format!("{cookie}=opaque; Path=/"))]);
        assert!(has(&elements, &PathElementRole::Waf, "huawei-cloud-waf"));
        assert!(!has(
            &elements,
            &PathElementRole::EdgeProvider,
            "huawei-cloud-waf"
        ));
    }
    let elements = detect_path_elements(&[
        header(
            "set-cookie",
            "HWWAFSESTIME=opaque; Path=/\nHWWAFSESID=opaque; Path=/",
        ),
        header("server", "elb"),
    ]);
    let waf = elements
        .iter()
        .find(|element| {
            element.role == PathElementRole::Waf && element.product == "huawei-cloud-waf"
        })
        .unwrap();
    assert_eq!(waf.evidence, ["cookie:HWWAFSESID", "cookie:HWWAFSESTIME"]);
    assert!(!has(
        &elements,
        &PathElementRole::EdgeProvider,
        "huawei-cloud-waf"
    ));
}

#[test]
fn huawei_waf_cookie_values_and_request_cookies_are_not_response_evidence() {
    for (name, value) in [
        ("Set-Cookie", "session=HWWAFSESID=opaque; Path=/"),
        ("Set-Cookie", "HWWAFSESID_fake=opaque; Path=/"),
        ("Set-Cookie", "ordinary=HWWAFSESTIME; Path=/"),
        ("Server", "elb"),
        ("Cookie", "HWWAFSESID=opaque; HWWAFSESTIME=opaque"),
    ] {
        let elements = detect_path_elements(&[header(name, value)]);
        assert!(!has(&elements, &PathElementRole::Waf, "huawei-cloud-waf"));
    }
}

#[test]
fn gcore_requires_two_shaped_cdn_node_headers() {
    let elements = detect_path_elements(&[
        header("Server", "nginx"),
        header("X-ID", "wa2-hw-edge-gc8"),
        header("X-ID-FE", "wa2-hw-edge-gc9"),
        header("Cache", "HIT"),
    ]);
    assert!(has(&elements, &PathElementRole::Cache, "gcore"));
    assert!(!has(&elements, &PathElementRole::EdgeProvider, "gcore"));
    assert!(!has(&elements, &PathElementRole::Waf, "gcore"));
}

#[test]
fn gcore_participation_survives_cloudflare_without_claiming_outer_edge() {
    let elements = detect_path_elements(&[
        header("Server", "cloudflare"),
        header("Cf-Ray", "a4f1497bcf0b5779-WAW"),
        header("X-ID", "am3-hw-edge-gpig-gc96"),
        header("X-ID-FE", "wa2-hw-edge-gc9"),
        header("X-ID-SHIELD", "am3-hw-edge-gc38"),
    ]);
    assert!(has(&elements, &PathElementRole::Cache, "gcore"));
    assert!(has(&elements, &PathElementRole::EdgeProvider, "cloudflare"));
    assert!(!has(&elements, &PathElementRole::EdgeProvider, "gcore"));
}

#[test]
fn gcore_generic_request_ids_and_incomplete_nodes_are_not_cdn_evidence() {
    for headers in [
        vec![header("X-ID", "-5479647df4-qq48q")],
        vec![
            header("X-ID", "-5479647df4-qq48q"),
            header("X-ID-FE", "anything"),
        ],
        vec![header("X-ID", "wa2-hw-edge-gc8")],
        vec![header("X-ID-FE", "wa2-hw-edge-gc9")],
        vec![
            header("X-ID", "wa2-hw-edge-gc8"),
            header("X-ID-FE", "wa2-edge-gc9"),
        ],
        vec![
            header("X-ID", "wa2-hw-edge-gc8"),
            header("X-ID-FE", "wa2-hw-edge-gc9evil"),
        ],
        vec![header("X-ID", "wa2-hw-edge-gc8"), header("X-ID-FE", "")],
        vec![header("Server", "gcore")],
        vec![header("Cache", "HIT")],
    ] {
        let elements = detect_path_elements(&headers);
        assert!(
            !has(&elements, &PathElementRole::Cache, "gcore"),
            "generic or incomplete Gcore marker: {headers:?}"
        );
    }
}

#[test]
fn cachefly_layer_headers_identify_cache_participation() {
    for (x_cf1, stage) in [
        ("29674:fK.waw1:co:1724626766:cacheN.waw1-01:H", "M"),
        ("28347:fA.waw1:cf:nom:cacheN.waw1-01:M", "H"),
        ("46806:fK.waw1:co:nots:cacheN.waw1-01:H", "M"),
    ] {
        let elements = detect_path_elements(&[
            header("X-CF1", x_cf1),
            header("X-CF2", stage),
            header("Server", "CFS 1124"),
        ]);
        assert!(has(&elements, &PathElementRole::Cache, "cachefly"));
        assert!(!has(&elements, &PathElementRole::EdgeProvider, "cachefly"));
    }
}

#[test]
fn cachefly_can_be_downstream_of_cloudflare_or_cloudfront() {
    let elements = detect_path_elements(&[
        header("Server", "cloudflare"),
        header("Cf-Ray", "a470ef4e19dbcae5-DUS"),
        header("X-CF1", "44057:fJ.fra2:co:1772819389:cacheN.fra2-01:H"),
        header("X-CF2", "H"),
        header("X-CF3", "M"),
        header("X-Amz-Cf-Id", "opaque-request-id"),
    ]);
    assert!(has(&elements, &PathElementRole::Cache, "cachefly"));
    assert!(has(&elements, &PathElementRole::EdgeProvider, "cloudflare"));
    assert!(has(
        &elements,
        &PathElementRole::EdgeProvider,
        "aws-cloudfront"
    ));
    assert!(!has(&elements, &PathElementRole::EdgeProvider, "cachefly"));
}

#[test]
fn cachefly_lone_or_unshaped_cache_headers_do_not_claim_product() {
    for headers in [
        vec![header(
            "X-CF1",
            "44057:fJ.fra2:co:1772819389:cacheN.fra2-01:H",
        )],
        vec![header("X-CF2", "H")],
        vec![header("Server", "CFS 1124")],
        vec![header("X-CF1", "arbitrary"), header("X-CF2", "H")],
        vec![
            header("X-CF1", "44057:fJ.fra2:co:1772819389:cacheN.fra2-01:H"),
            header("X-CF2", "unknown"),
        ],
        vec![
            header(
                "X-CF1",
                "44057:fJ.fra2:co:1772819389:cacheN.fra2-01:H:extra",
            ),
            header("X-CF2", "H"),
        ],
        vec![
            header("X-CF1", "44057:fJ.fra2:co:1772819389:cdn.fra2-01:H"),
            header("X-CF2", "H"),
        ],
    ] {
        let elements = detect_path_elements(&headers);
        assert!(
            !has(&elements, &PathElementRole::Cache, "cachefly"),
            "generic/unshaped cache marker: {headers:?}"
        );
    }
}

#[test]
fn variti_protection_header_is_middleware_not_assumed_waf_or_bot_enforcement() {
    for value in ["83600264:3", "83599975:12", "83636233:13"] {
        let elements =
            detect_path_elements(&[header("Server", "nginx"), header("X-VARITI-CCR", value)]);
        assert!(has(
            &elements,
            &PathElementRole::SecurityMiddleware,
            "variti"
        ));
        assert!(!has(&elements, &PathElementRole::Waf, "variti"));
        assert!(!has(&elements, &PathElementRole::BotManagement, "variti"));
        assert!(!has(&elements, &PathElementRole::EdgeProvider, "variti"));
    }
}

#[test]
fn variti_header_needs_vendor_specific_numeric_pair() {
    for value in [
        "",
        " ",
        "unknown",
        "0",
        ":42",
        "83600264:",
        "83600264:3:4",
        "83600264:-1",
        "foo:3",
    ] {
        let elements = detect_path_elements(&[header("X-VARITI-CCR", value)]);
        assert!(
            !has(&elements, &PathElementRole::SecurityMiddleware, "variti"),
            "malformed value: {value:?}"
        );
    }
    assert!(!has(
        &detect_path_elements(&[header("X-Tilda-Server", "15")]),
        PathElementRole::SecurityMiddleware,
        "variti"
    ));
}

#[test]
fn arvancloud_server_product_identifies_cdn_participation() {
    let elements =
        detect_path_elements(&[header("Server", "ArvanCloud"), header("X-Cache", "HIT")]);
    assert!(has(&elements, &PathElementRole::EdgeProvider, "arvancloud"));
    assert!(!has(&elements, &PathElementRole::Waf, "arvancloud"));
    assert!(!has(&elements, &PathElementRole::Cache, "arvancloud"));
    for banner in ["ARVANCLOUD", "ArvanCloud/1.0", "nginx/1.25 ArvanCloud"] {
        assert!(has(
            &detect_path_elements(&[header("Server", banner)]),
            PathElementRole::EdgeProvider,
            "arvancloud"
        ));
    }
}

#[test]
fn arvancloud_generic_or_comment_only_banners_do_not_match() {
    for server in [
        "notArvanCloud",
        "arvancloud-proxy",
        "OtherProxy/1.0 (powered by ArvanCloud)",
        "ArvanCloud/",
        "ArvanCloud/1.0/2.0",
    ] {
        assert!(
            !has(
                &detect_path_elements(&[header("Server", server)]),
                PathElementRole::EdgeProvider,
                "arvancloud"
            ),
            "bad server banner: {server}"
        );
    }
}

#[test]
fn azion_requires_both_ordinary_diagnostic_headers_and_is_not_waf_evidence() {
    let elements = detect_path_elements(&[
        header(
            "X-Azion-Request-Id",
            "0123456789abcdef0123456789abcdef-1234",
        ),
        header("x-azion-edge-location", "WAW"),
        header("Server", "cloudflare"),
        header("cf-ray", "abcd0000-WAW"),
    ]);
    assert!(has(&elements, &PathElementRole::EdgeProvider, "azion"));
    assert!(has(&elements, &PathElementRole::EdgeProvider, "cloudflare"));
    assert!(!has(&elements, &PathElementRole::Waf, "azion"));
    assert!(!has(&elements, &PathElementRole::Cache, "azion"));
    let marker = elements.iter().find(|p| p.product == "azion").unwrap();
    assert_eq!(
        marker.evidence,
        ["headers:x-azion-request-id+x-azion-edge-location"]
    );
}

#[test]
fn azion_partial_debug_or_empty_headers_are_not_evidence() {
    for headers in [
        vec![header("x-azion-request-id", "opaque")],
        vec![header("x-azion-edge-location", "WAW")],
        vec![header("x-azion-edge-pop", "WAW")],
        vec![header("server", "Azion")],
        vec![
            header("x-azion-request-id", " "),
            header("x-azion-edge-location", "WAW"),
        ],
        vec![
            header("x-azion-request-id", "opaque"),
            header("x-azion-edge-location", " \t"),
        ],
        vec![header("x-cache", "HIT"), header("x-azion-edge-pop", "WAW")],
    ] {
        assert!(
            !has(
                &detect_path_elements(&headers),
                &PathElementRole::EdgeProvider,
                "azion"
            ),
            "Azion false-positive from {headers:?}"
        );
    }
    assert!(has(
        &detect_path_elements(&[
            header("x-azion-request-id", "opaque-nonhex"),
            header("x-azion-edge-location", "non-standard-site-code"),
        ]),
        PathElementRole::EdgeProvider,
        "azion"
    ));
}

#[test]
fn qrator_tracking_cookie_identifies_bot_management_without_edge_claim() {
    let elements = detect_path_elements(&[
        header(
            "Set-Cookie",
            "session=opaque; Expires=Wed, 21 Oct 2027 07:28:00 GMT",
        ),
        header("Set-Cookie", "qrator_jsid=opaque; Path=/; Secure"),
        header("Cf-Ray", "abcdef12-PRG"),
    ]);
    assert!(has(&elements, &PathElementRole::BotManagement, "qrator"));
    assert!(has(&elements, &PathElementRole::EdgeProvider, "cloudflare"));
    assert!(!has(&elements, &PathElementRole::EdgeProvider, "qrator"));
    assert!(!has(&elements, &PathElementRole::Waf, "qrator"));
    assert_eq!(
        elements
            .iter()
            .find(|p| p.product == "qrator")
            .unwrap()
            .evidence,
        ["cookie:qrator_jsid"]
    );
}

#[test]
fn qrator_origin_bound_headers_request_cookies_and_lookalikes_are_excluded() {
    for headers in [
        vec![header(
            "X-Qrator-RequestID",
            "f4b16a6bf0bcc8bebc394a2824d5d569",
        )],
        vec![header("X-Qrator-IP-Source", "198.51.100.3")],
        vec![header("Cookie", "qrator_jsid=opaque")],
        vec![header("Set-Cookie", "fake=qrator_jsid=opaque; Path=/")],
        vec![header("Set-Cookie", "qrator_jsid_other=opaque; Path=/")],
        vec![header("Server", "QRATOR")],
    ] {
        assert!(
            !has(
                &detect_path_elements(&headers),
                &PathElementRole::BotManagement,
                "qrator"
            ),
            "Qrator false-positive from {headers:?}"
        );
    }
}

#[test]
fn anubis_auth_and_verification_response_cookies_are_independent() {
    let elements = detect_path_elements(&[header(
        "Set-Cookie",
        "techaro.lol-anubis-auth=; Path=/; Max-Age=0; SameSite=Lax\r\ntecharo.lol-anubis-cookie-verification=opaque; Path=/",
    )]);
    assert!(has(&elements, &PathElementRole::BotManagement, "anubis"));
    assert_eq!(
        elements
            .iter()
            .find(|p| p.product == "anubis")
            .unwrap()
            .evidence,
        [
            "cookie:techaro.lol-anubis-auth*",
            "cookie:techaro.lol-anubis-cookie-verification*",
        ]
    );
    for cookie in [
        "techaro.lol-anubis-auth",
        "techaro.lol-anubis-auth-variant",
        "techaro.lol-anubis-cookie-verification",
        "techaro.lol-anubis-cookie-verification-variant",
    ] {
        let elements = detect_path_elements(&[header(
            "Set-Cookie",
            &format!("{cookie}=opaque; Path=/; Secure"),
        )]);
        assert!(has(&elements, &PathElementRole::BotManagement, "anubis"));
    }
}

#[test]
fn anubis_body_challenge_detected_without_cookie_or_new_network_request() {
    let body = br#"<html><head>
    <script type='application/json' id='anubis_version'>"1.28.0"</script>
    <script id="anubis_challenge" type="application/json">{"difficulty":5}</script>
    </head><body><h1>Making sure you're not a bot</h1></body></html>"#;
    let elements =
        detect_path_elements_with_body(&[header("Content-Type", "text/html; charset=utf-8")], body);
    assert!(has(&elements, &PathElementRole::BotManagement, "anubis"));
    assert_eq!(
        elements
            .iter()
            .find(|p| p.product == "anubis")
            .unwrap()
            .evidence,
        ["body:anubis-version+challenge-scripts"]
    );
}

#[test]
fn anubis_cookie_and_body_evidence_are_merged_without_new_edge_role() {
    let body = br#"<script id="anubis_version" type="application/json">"1.28"</script>
    <script id="anubis_challenge" type="application/json">{}</script>"#;
    let elements = detect_path_elements_with_body(
        &[
            header("Cf-Ray", "abcdef12-WAW"),
            header("Set-Cookie", "techaro.lol-anubis-auth=; Path=/"),
        ],
        body,
    );
    assert!(has(&elements, &PathElementRole::BotManagement, "anubis"));
    assert!(has(&elements, &PathElementRole::EdgeProvider, "cloudflare"));
    assert!(!has(&elements, &PathElementRole::EdgeProvider, "anubis"));
    assert_eq!(
        elements
            .iter()
            .find(|p| p.product == "anubis")
            .unwrap()
            .evidence,
        [
            "cookie:techaro.lol-anubis-auth*",
            "body:anubis-version+challenge-scripts",
        ]
    );
}

#[test]
fn anubis_stray_body_strings_do_not_identify_challenge() {
    for body in [
        "<html><a href='https://github.com/TecharoHQ/anubis'>Anubis</a></html>",
        "<html><script id=\"anubis_challenge\"></script></html>",
        "<html><script id=\"anubis_version\"></script></html>",
        "<html><p id=\"anubis_challenge\">id=\"anubis_version\"</p></html>",
        "<html><script id=\"anubis_challenge\"></script><pre>id=\"anubis_version\"</pre></html>",
        "",
    ] {
        let elements = detect_path_elements_with_body(&[], body.as_bytes());
        assert!(
            !has(&elements, &PathElementRole::BotManagement, "anubis"),
            "false-positive Anubis body: {body}"
        );
    }
    for headers in [
        vec![header("Cookie", "techaro.lol-anubis-auth=opaque")],
        vec![header("Set-Cookie", "login=techaro.lol-anubis-auth=opaque")],
        vec![header("Set-Cookie", "techaro.lol-anubis-authentic=opaque")],
    ] {
        assert!(!has(
            &detect_path_elements(&headers),
            &PathElementRole::BotManagement,
            "anubis"
        ));
    }
}

#[test]
fn anubis_body_scan_is_bounded_and_pure_header_scanner_ignores_body() {
    let body = format!(
        "{}<script id=\"anubis_version\"></script><script id=\"anubis_challenge\"></script>",
        "x".repeat(64 * 1024)
    );
    assert!(!has(
        &detect_path_elements_with_body(&[], body.as_bytes()),
        PathElementRole::BotManagement,
        "anubis"
    ));
    assert!(!has(
        &detect_path_elements(&[]),
        &PathElementRole::BotManagement,
        "anubis"
    ));
}
