use foiled_api::{AppState, catalogue::Catalogue};
use foiled_core::catalogue::Artefact;
use std::sync::Arc;

/// Exercise launch workflows using the pinned catalogue a built lab supplies.
pub fn install(state: &mut AppState) {
    let mut entries = state.catalogue.entries().to_vec();
    let demo = entries
        .iter_mut()
        .find(|e| e.id == "foiled/demo-app/1.0.0")
        .unwrap();
    let Some(Artefact::Sandbox(sandbox)) = &mut demo.artefact else {
        panic!("expected sandbox")
    };
    sandbox.image = Some(format!("example.invalid/demo@sha256:{}", "a".repeat(64)));
    state.catalogue = Arc::new(Catalogue::from_entries(entries));
}
