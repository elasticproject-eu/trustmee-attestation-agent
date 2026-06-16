// Copyright (c) 2022 Alibaba Cloud
//
// SPDX-License-Identifier: Apache-2.0
//

use super::{Attester, TeeEvidence};
use anyhow::*;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde::{Deserialize, Serialize};
use trustmee_attester::{build_trustmee_json_cmw, BuildInput, ComponentSource, Endorsement};

/// Path to a WASM verifier component to staple (its bytes are embedded) into the TrustMee CMW.
const ENV_COMPONENT_PATH: &str = "TRUSTMEE_VERIFIER_COMPONENT_PATH";
/// Reference to a WASM verifier component by id (`component-<sha256>`) or `oci`/`http(s)`/`file`
/// URL; the component is resolved by the verifier, not embedded.
const ENV_COMPONENT_ID: &str = "TRUSTMEE_VERIFIER_COMPONENT_ID";
/// Media type recorded for the inner evidence carried by the CMW EAT.
const ENV_EVIDENCE_MEDIA_TYPE: &str = "TRUSTMEE_EVIDENCE_MEDIA_TYPE";
/// Selects which TEE collateral to fetch and attach to the CMW (`snp`/`tdx`/`sgx`). Only honoured
/// when the `trustmee-collateral` feature is enabled; otherwise ignored.
#[cfg(any(feature = "trustmee-collateral", test))]
const ENV_COLLATERAL_TEE: &str = "TRUSTMEE_COLLATERAL_TEE";
/// The inner `SampleQuote` is JSON, so default the CMW evidence media type accordingly.
const DEFAULT_EVIDENCE_MEDIA_TYPE: &str = "application/json";

// Sample attester is always supported
pub fn detect_platform() -> bool {
    true
}

// A simple example of TEE evidence.
#[derive(Serialize, Deserialize, Debug)]
struct SampleQuote {
    svn: String,
    report_data: String,
}

#[derive(Debug, Default)]
pub struct SampleAttester {}

#[async_trait::async_trait]
impl Attester for SampleAttester {
    async fn get_evidence(&self, report_data: Vec<u8>) -> Result<TeeEvidence> {
        let evidence = SampleQuote {
            svn: "1".to_string(),
            report_data: base64::engine::general_purpose::STANDARD.encode(report_data),
        };
        let evidence = serde_json::to_value(&evidence).context("Serialize sample evidence failed")?;

        // The platform-agnostic-attestation-verification stack treats the `sample` TEE type as a
        // sentinel that selects WASM-based verification. Its WASM driver expects the evidence to be
        // a URL-safe base64 (no-pad) string carrying raw TrustMee CMW bytes. When a verifier
        // component is configured, wrap the sample evidence into that format; otherwise keep the
        // legacy object so non-TrustMee (vanilla CoCo-AS) deployments keep working.
        match resolve_component_source()? {
            Some(component_source) => wrap_in_trustmee_cmw(&evidence, component_source).await,
            None => Ok(evidence),
        }
    }

    fn supports_runtime_measurement(&self) -> bool {
        false
    }
}

/// Resolve the verifier component reference from the environment.
///
/// Precedence: a stapled component path takes priority over an id/URL reference. Returns `None`
/// when neither is configured, signalling that the legacy (unwrapped) evidence should be returned.
fn resolve_component_source() -> Result<Option<ComponentSource>> {
    if let std::result::Result::Ok(path) = std::env::var(ENV_COMPONENT_PATH) {
        let bytes = std::fs::read(&path).with_context(|| {
            format!("read TrustMee verifier component from {ENV_COMPONENT_PATH}={path}")
        })?;
        return Ok(Some(ComponentSource::Bytes(bytes)));
    }

    if let std::result::Result::Ok(id) = std::env::var(ENV_COMPONENT_ID) {
        return Ok(Some(ComponentSource::Id(id)));
    }

    Ok(None)
}

/// Wrap the inner sample evidence into a TrustMee CMW and base64url-encode it as a JSON string,
/// the format the platform-agnostic-attestation-verification WASM verifier consumes.
async fn wrap_in_trustmee_cmw(
    evidence: &serde_json::Value,
    component_source: ComponentSource,
) -> Result<TeeEvidence> {
    let evidence_media_type = std::env::var(ENV_EVIDENCE_MEDIA_TYPE)
        .unwrap_or_else(|_| DEFAULT_EVIDENCE_MEDIA_TYPE.to_string());

    let evidence = serde_json::to_vec(evidence).context("Serialize inner sample evidence failed")?;
    let endorsements = resolve_collateral(&evidence).await?;

    let input = BuildInput {
        evidence,
        evidence_media_type,
        component_source,
        endorsements,
    };

    let built = build_trustmee_json_cmw(&input).context("Build TrustMee CMW for sample evidence")?;

    Ok(serde_json::Value::String(
        URL_SAFE_NO_PAD.encode(&built.cmw_json_bytes),
    ))
}

/// Fetch SNP/TDX/SGX collateral as CMW endorsements when the `trustmee-collateral` feature is
/// enabled and `TRUSTMEE_COLLATERAL_TEE` names an implemented TEE type. Returns an empty vec when
/// collateral is not requested (env var unset).
#[cfg(feature = "trustmee-collateral")]
async fn resolve_collateral(evidence: &[u8]) -> Result<Vec<Endorsement>> {
    use trustmee_attester::{
        fetch_collateral_async, CollateralSource, SgxCollateralOptions, SnpCollateralOptions,
        TdxCollateralOptions,
    };

    let tee = match std::env::var(ENV_COLLATERAL_TEE) {
        std::result::Result::Ok(tee) => tee,
        Err(_) => return Ok(Vec::new()),
    };

    let source = match tee.to_ascii_lowercase().as_str() {
        "snp" => CollateralSource::Snp(SnpCollateralOptions::default()),
        "tdx" => CollateralSource::Tdx(TdxCollateralOptions::default()),
        "sgx" => CollateralSource::Sgx(SgxCollateralOptions::default()),
        other => bail!(
            "unsupported {ENV_COLLATERAL_TEE}={other:?}; implemented collateral sources are: snp, tdx, sgx"
        ),
    };

    fetch_collateral_async(evidence, &source)
        .await
        .with_context(|| format!("fetch {tee} collateral for sample evidence"))
}

/// No-op when the `trustmee-collateral` feature is disabled: no collateral is ever attached and
/// none of the heavy fetcher dependencies are pulled in.
#[cfg(not(feature = "trustmee-collateral"))]
async fn resolve_collateral(_evidence: &[u8]) -> Result<Vec<Endorsement>> {
    Ok(Vec::new())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn clear_env() {
        std::env::remove_var(ENV_COMPONENT_PATH);
        std::env::remove_var(ENV_COMPONENT_ID);
        std::env::remove_var(ENV_EVIDENCE_MEDIA_TYPE);
        std::env::remove_var(ENV_COLLATERAL_TEE);
    }

    // `std::env` is process-global and `cargo test` runs tests concurrently, so all behaviours are
    // exercised in one sequential test to avoid env-var races.
    #[tokio::test]
    async fn sample_evidence_format() {
        let attester = SampleAttester::default();

        // 1. No component configured -> legacy object {"svn","report_data"} unchanged.
        clear_env();
        let legacy = attester
            .get_evidence(b"sample-runtime-data".to_vec())
            .await
            .expect("get_evidence (legacy)");
        let obj = legacy.as_object().expect("legacy evidence is an object");
        assert_eq!(obj.get("svn").and_then(|v| v.as_str()), Some("1"));
        assert!(obj.contains_key("report_data"));

        // 2. Component id configured -> base64url string carrying raw TrustMee CMW bytes.
        std::env::set_var(ENV_COMPONENT_ID, "component-".to_string() + &"a".repeat(64));
        let wrapped = attester
            .get_evidence(b"sample-runtime-data".to_vec())
            .await
            .expect("get_evidence (cmw)");

        let encoded = wrapped.as_str().expect("CMW evidence is a JSON string");
        let cmw_bytes = URL_SAFE_NO_PAD.decode(encoded).expect("base64url decode CMW");
        let cmw: serde_json::Value =
            serde_json::from_slice(&cmw_bytes).expect("CMW bytes parse as JSON");
        assert_eq!(
            cmw.get("__cmwc_t").and_then(|v| v.as_str()),
            Some(trustmee_attester::TRUSTMEE_COLLECTION_TYPE)
        );
        assert!(cmw.get("evidence").is_some(), "CMW carries an evidence entry");

        // 3. (collateral feature only) An unimplemented collateral TEE type errors clearly,
        // without any network access.
        #[cfg(feature = "trustmee-collateral")]
        {
            std::env::set_var(ENV_COLLATERAL_TEE, "not-a-tee");
            let err = attester
                .get_evidence(b"sample-runtime-data".to_vec())
                .await
                .expect_err("unsupported collateral TEE should error");
            assert!(
                format!("{err:#}").contains("implemented collateral sources"),
                "unexpected error: {err:#}"
            );
        }

        clear_env();
    }
}
