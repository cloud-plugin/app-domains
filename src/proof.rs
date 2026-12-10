use std::{net::SocketAddr, sync::Arc, time::Duration};

use hickory_resolver::{
    TokioResolver,
    config::{ConnectionConfig, NameServerConfig, ResolveHosts, ResolverConfig},
    net::runtime::TokioRuntimeProvider,
    proto::rr::{Name, RData, Record},
};
use tokio::sync::Semaphore;
use wire::cloud::FailureCode;

use spitzli_domain::Result;

const DNS_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Clone)]
pub struct DomainProof {
    resolver: TokioResolver,
    probes: Arc<Semaphore>,
}

impl DomainProof {
    pub fn new(address: SocketAddr) -> anyhow::Result<Self> {
        anyhow::ensure!(
            address.port() != 0 && !address.ip().is_unspecified(),
            "domain verification requires a specific trusted DNS resolver address"
        );
        let mut connections = vec![ConnectionConfig::udp(), ConnectionConfig::tcp()];
        for connection in &mut connections {
            connection.port = address.port();
        }
        let config = ResolverConfig::from_name_servers(vec![NameServerConfig::new(
            address.ip(),
            true,
            connections,
        )]);
        let mut resolver =
            TokioResolver::builder_with_config(config, TokioRuntimeProvider::default());
        let options = resolver.options_mut();
        options.cache_size = 0;
        options.attempts = 1;
        options.use_hosts_file = ResolveHosts::Never;
        options.timeout = DNS_TIMEOUT;
        Ok(Self {
            resolver: resolver.build()?,
            probes: Arc::new(Semaphore::new(16)),
        })
    }

    pub(crate) async fn matches(&self, name: &str, value: &str) -> Result<bool> {
        let _permit = self.probes.try_acquire().map_err(|_| FailureCode::Busy)?;
        let name = Name::from_ascii(format!("{name}.")).map_err(|_| FailureCode::Unavailable)?;
        match tokio::time::timeout(DNS_TIMEOUT, self.resolver.txt_lookup(name.clone())).await {
            Ok(Ok(reply)) => Ok(contains_proof(reply.answers(), &name, value)),
            Ok(Err(error)) if error.is_no_records_found() || error.is_nx_domain() => Ok(false),
            _ => Err(FailureCode::Unavailable.into()),
        }
    }
}

pub(super) fn contains_proof(records: &[Record], name: &Name, value: &str) -> bool {
    records.iter().any(|record| {
        if &record.name != name {
            return false;
        }
        let RData::TXT(text) = &record.data else {
            return false;
        };
        text.txt_data
            .iter()
            .flat_map(|chunk| chunk.iter().copied())
            .eq(value.bytes())
    })
}
