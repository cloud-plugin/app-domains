//! App domain reservation, ownership verification and edge reconciliation.
mod proof;
mod routing;
#[cfg(test)]
mod tests;

use anyhow::Context as _;
use proof::DomainProof;
use provider::{
    Provider,
    registry::{PluginInstallation, PluginManifest, validate_selected_dependencies},
};
use serde::Deserialize;
use spitzli_domain::{App, Project, Result, identity::Actor};
use spitzli_storage::{
    app_domains::{AppDomain, AppDomainStore},
    domain_routes::DomainRouteStore,
};
use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    net::SocketAddr,
    sync::{Arc, Mutex},
};
use wire::{cloud::FailureCode, hosting::Capabilities};

const MANIFEST: &str = include_str!("../plugin.yml");
const RESERVATIONS_MANIFEST: &str = include_str!("../reservations.yml");

#[derive(Clone, Copy, Default, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    #[default]
    Routing,
    ReservationsOnly,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub dns_resolver: SocketAddr,
    #[serde(default)]
    pub allow_site: bool,
    #[serde(default)]
    pub mode: Mode,
    /// Optional pin to the deployment's hosting installation.
    pub hosting_instance: Option<String>,
}

#[derive(Clone)]
pub struct DomainReservations {
    pub allow_site: bool,
    proof: DomainProof,
    active_projects: Arc<Mutex<HashSet<i64>>>,
}

struct ProjectProbe<'a> {
    projects: &'a Mutex<HashSet<i64>>,
    project: i64,
}

impl Drop for ProjectProbe<'_> {
    fn drop(&mut self) {
        if let Ok(mut projects) = self.projects.lock() {
            projects.remove(&self.project);
        }
    }
}

impl DomainReservations {
    fn new(allow_site: bool, dns_resolver: SocketAddr) -> anyhow::Result<Self> {
        Ok(Self {
            allow_site,
            proof: DomainProof::new(dns_resolver)?,
            active_projects: Arc::new(Mutex::new(HashSet::new())),
        })
    }

    fn project_probe(&self, project: Project) -> Result<ProjectProbe<'_>> {
        let mut projects = self
            .active_projects
            .lock()
            .map_err(|_| FailureCode::Unavailable)?;
        if !projects.insert(project.0) {
            return Err(FailureCode::Busy.into());
        }
        Ok(ProjectProbe {
            projects: &self.active_projects,
            project: project.0,
        })
    }

    pub async fn verify(
        &self,
        store: &dyn AppDomainStore,
        actor: &Actor,
        target: (Project, App),
        id: i64,
        request_id: &str,
    ) -> Result<AppDomain> {
        let domain = store.app_domain_for_verification(actor, target, id).await?;
        if let Some(challenge) = &domain.challenge {
            let _project_probe = self.project_probe(target.0)?;
            let matched = self
                .proof
                .matches(&challenge.name, &challenge.value)
                .await?;
            let verified = store
                .record_app_domain_verification(actor, target, id, matched, request_id)
                .await?;
            tracing::info!(%request_id, project = target.0.0, app = target.1.0, domain = id, matched, "domain ownership checked");
            Ok(verified)
        } else {
            Ok(domain)
        }
    }
}

pub struct Plugin {
    pub reservations: DomainReservations,
    mode: Mode,
    instance: String,
    hosting: Arc<dyn Provider>,
}

impl Plugin {
    pub async fn bind(
        settings: Settings,
        instance: &str,
        hosting: Option<&Arc<dyn Provider>>,
    ) -> anyhow::Result<Self> {
        let hosting = hosting.context("app_domains requires an installed hosting provider")?;
        let caps = tokio::time::timeout(provider::CALL_TIMEOUT, hosting.inspect())
            .await
            .context("app_domains hosting capability inspection timed out")?
            .context("app_domains could not inspect the selected hosting provider")?;
        validate_binding(&settings, instance, &caps)?;
        tracing::info!(
            plugin = "app-domains",
            hosting = instance,
            routing = settings.mode == Mode::Routing,
            "activated domain plugin"
        );
        Ok(Self {
            reservations: DomainReservations::new(settings.allow_site, settings.dns_resolver)?,
            mode: settings.mode,
            instance: instance.into(),
            hosting: hosting.clone(),
        })
    }

    pub async fn run(
        self,
        store: impl DomainRouteStore,
        stop: tokio::sync::watch::Receiver<()>,
    ) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.mode == Mode::Routing,
            "domain route worker requires app_domains routing mode"
        );
        routing::run(
            store,
            self.instance,
            self.hosting,
            self.reservations.proof,
            stop,
        )
        .await
    }
}

fn validate_binding(
    settings: &Settings,
    instance: &str,
    caps: &Capabilities,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        matches!(
            caps.contract.as_str(),
            provider::CONTRACT | provider::PROJECT_SCOPED_CONTRACT
        ) && caps.max_replicas > 0,
        "app_domains requires the hosting v1 contract on installation {instance:?}"
    );
    let manifest: PluginManifest = yaml_serde::from_str(match settings.mode {
        Mode::Routing => MANIFEST,
        Mode::ReservationsOnly => RESERVATIONS_MANIFEST,
    })?;
    let selected = settings.hosting_instance.as_deref().unwrap_or(instance);
    // Keep host and plugin IDs separate even if an operator gives both the same name.
    let plugins = BTreeMap::from([
        (
            "extension/app-domains".into(),
            PluginInstallation {
                manifest,
                capabilities: BTreeSet::new(),
                bindings: BTreeMap::from([("hosting".into(), format!("hosting/{selected}"))]),
            },
        ),
        (
            format!("hosting/{instance}"),
            PluginInstallation {
                manifest: yaml_serde::from_str(provider::HOSTING_MANIFEST)?,
                capabilities: caps
                    .domain_routes
                    .then(|| "domain_routes".into())
                    .into_iter()
                    .collect(),
                bindings: BTreeMap::new(),
            },
        ),
    ]);
    validate_selected_dependencies(&plugins, ["extension/app-domains"])
}
