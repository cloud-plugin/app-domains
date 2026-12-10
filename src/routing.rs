use std::{sync::Arc, time::Duration};

use provider::{CALL_TIMEOUT, Provider};
use wire::hosting::DomainRouteState;

use super::proof::DomainProof;
use spitzli_domain::Result;
use spitzli_storage::domain_routes::{DomainRouteStore, RouteWork};

async fn reconcile(
    store: &dyn DomainRouteStore,
    edge: &dyn Provider,
    dns: &DomainProof,
    work: &RouteWork,
) -> Result<()> {
    let request_id = {
        let mut random = [0; 16];
        getrandom::fill(&mut random).map_err(|_| wire::cloud::FailureCode::Unavailable)?;
        hex::encode(random)
    };
    if !work.intent.withdraw
        && let Some(challenge) = &work.challenge
    {
        let name = format!("_spitzli-verify.{}", work.intent.hostname);
        match dns.matches(&name, challenge).await {
            Ok(true) => {}
            Ok(false) => {
                tracing::info!(%request_id, assignment=work.intent.assignment, "domain proof no longer present");
                return store.pause_unverified(work).await;
            }
            Err(error) => {
                tracing::warn!(%request_id, assignment=work.intent.assignment, code=%error, "domain proof unavailable");
                return store
                    .finish(work, DomainRouteState::Pending, &request_id)
                    .await;
            }
        }
    }
    if !work.intent.withdraw && !work.publishable {
        return store
            .finish(work, DomainRouteState::Pending, &request_id)
            .await;
    }
    let mut intent = work.intent.clone();
    intent.request_id.clone_from(&request_id);
    let outcome = tokio::time::timeout(CALL_TIMEOUT, edge.domain_route(intent)).await;
    let state = match outcome {
        Ok(Ok(report)) => {
            DomainRouteState::try_from(report.state).unwrap_or(DomainRouteState::Pending)
        }
        _ => DomainRouteState::Pending,
    };
    tracing::info!(
        %request_id, assignment=work.intent.assignment, project=work.intent.project,
        withdraw=work.intent.withdraw, ?state, "domain route reconciled"
    );
    store.finish(work, state, &request_id).await
}

pub(crate) async fn run(
    store: impl DomainRouteStore,
    instance: String,
    edge: Arc<dyn Provider>,
    dns: DomainProof,
    mut stop: tokio::sync::watch::Receiver<()>,
) -> anyhow::Result<()> {
    while stop.has_changed().is_ok() {
        let delay = match store.claim(&instance).await {
            Ok(Some(work)) => {
                if let Err(error) = reconcile(&store, &*edge, &dns, &work).await {
                    tracing::warn!(assignment=work.intent.assignment, code=%error, "domain route checkpoint failed");
                    Duration::from_secs(1)
                } else {
                    continue;
                }
            }
            Ok(None) => Duration::from_millis(250),
            Err(error) => {
                tracing::warn!(code=%error, "domain route claim failed");
                Duration::from_secs(1)
            }
        };
        if tokio::time::timeout(delay, stop.changed()).await.is_ok() {
            break;
        }
    }
    Ok(())
}
