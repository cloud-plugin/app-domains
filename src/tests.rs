use super::proof::contains_proof;
use hickory_resolver::proto::{
    op::Message,
    rr::{Name, RData, Record, RecordType, rdata::TXT},
};
use spitzli_storage::app_domains::DomainChallenge;
use std::time::Duration;
use tokio::net::UdpSocket;

use super::*;

#[tokio::test]
async fn concurrent_probes_do_not_block_other_projects() {
    let resolver = DomainReservations::new(false, "127.0.0.1:53".parse().unwrap()).unwrap();
    let first = resolver.project_probe(Project(1)).unwrap();
    assert!(resolver.project_probe(Project(1)).is_err());
    assert!(resolver.project_probe(Project(2)).is_ok());
    drop(first);
    assert!(resolver.project_probe(Project(1)).is_ok());
}

#[test]
fn proof_matches_one_complete_txt_record_for_the_exact_owner() {
    let name = Name::from_ascii("_spitzli-verify.customer.test.").unwrap();
    let other = Name::from_ascii("_spitzli-verify.unrelated.test.").unwrap();
    let value = "spitzli-verification=verify-me";
    let record = |name, values: Vec<String>| {
        Record::from_rdata(
            name,
            60,
            RData::TXT(TXT::try_new(values.into_iter().map(String::into_bytes)).unwrap()),
        )
    };
    assert!(contains_proof(
        &[record(
            name.clone(),
            vec!["spitzli-verification=".into(), "verify-me".into()]
        )],
        &name,
        value,
    ));
    assert!(!contains_proof(
        &[
            record(other, vec![value.into()]),
            record(name.clone(), vec![format!("prefix:{value}")]),
            record(name.clone(), vec!["spitzli-verification=".into()]),
            record(name.clone(), vec!["verify-me".into()]),
        ],
        &name,
        value,
    ));
}

#[tokio::test]
async fn resolver_checks_fresh_txt_on_the_configured_local_port() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let resolver = DomainReservations::new(false, socket.local_addr().unwrap()).unwrap();
    let challenge = DomainChallenge {
        name: "_spitzli-verify.customer.test".into(),
        record_type: "TXT",
        value: "spitzli-verification=right".into(),
    };
    let responder = async {
        let mut buffer = [0; 512];
        for value in ["spitzli-verification=wrong", &challenge.value] {
            let (length, remote) = socket.recv_from(&mut buffer).await.unwrap();
            let request = Message::from_vec(&buffer[..length]).unwrap();
            let query = &request.queries[0];
            assert_eq!(
                query.name(),
                &Name::from_ascii("_spitzli-verify.customer.test.").unwrap()
            );
            assert_eq!(query.query_type(), RecordType::TXT);
            let owner = query.name().clone();
            let mut answer = request.into_response();
            answer.add_answer(Record::from_rdata(
                owner,
                60,
                RData::TXT(TXT::try_from(value.to_owned()).unwrap()),
            ));
            socket
                .send_to(&answer.to_vec().unwrap(), remote)
                .await
                .unwrap();
        }
    };
    let probes = async {
        assert!(
            !resolver
                .proof
                .matches(&challenge.name, &challenge.value)
                .await
                .unwrap()
        );
        assert!(
            resolver
                .proof
                .matches(&challenge.name, &challenge.value)
                .await
                .unwrap()
        );
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(responder, probes);
    })
    .await
    .unwrap();
}

fn settings(mode: Mode, pin: Option<&str>) -> Settings {
    Settings {
        dns_resolver: "127.0.0.1:53".parse().unwrap(),
        allow_site: false,
        mode,
        hosting_instance: pin.map(str::to_owned),
    }
}

#[test]
fn activation_requires_the_selected_hosting_contract_and_negotiated_capability() {
    let mut caps = Capabilities {
        contract: provider::CONTRACT.into(),
        max_replicas: 1,
        ..Default::default()
    };
    let routing = settings(Mode::Routing, Some("small-host"));
    assert!(
        validate_binding(&routing, "small-host", &caps)
            .unwrap_err()
            .to_string()
            .contains("domain_routes")
    );
    validate_binding(&settings(Mode::ReservationsOnly, None), "small-host", &caps).unwrap();
    caps.domain_routes = true;
    validate_binding(&routing, "small-host", &caps).unwrap();
    assert!(
        validate_binding(&routing, "another-host", &caps)
            .unwrap_err()
            .to_string()
            .contains("unavailable installation")
    );
    caps.contract = "unrelated.contract.v1".into();
    assert!(validate_binding(&routing, "small-host", &caps).is_err());
}

mod worker {
    use super::*;
    use provider::Call;
    use spitzli_storage::domain_routes::RouteWork;
    use wire::hosting::{
        Allocation, ConfigStatus, DomainRoute, DomainRouteObservation, DomainRouteState,
        HostingConfig, Observation, ResourceRef,
    };

    struct Hosting {
        request_id: Arc<Mutex<Option<String>>>,
    }
    impl Provider for Hosting {
        fn inspect(&self) -> Call<'_, Capabilities> {
            Box::pin(async {
                Ok(Capabilities {
                    contract: provider::CONTRACT.into(),
                    domain_routes: true,
                    max_replicas: 1,
                    ..Default::default()
                })
            })
        }
        fn validate(&self, _: HostingConfig) -> Call<'_, ConfigStatus> {
            unreachable!()
        }
        fn ensure(&self, _: Allocation) -> Call<'_, Observation> {
            unreachable!()
        }
        fn observe(&self, _: ResourceRef) -> Call<'_, Observation> {
            unreachable!()
        }
        fn delete(&self, _: Allocation) -> Call<'_, Observation> {
            unreachable!()
        }

        fn domain_route(&self, intent: DomainRoute) -> Call<'_, DomainRouteObservation> {
            Box::pin(async move {
                assert_eq!(intent.assignment, "70");
                assert_eq!(intent.project, "21");
                assert_eq!(intent.resource, "32");
                assert_eq!(intent.expected_generation, 4);
                assert_eq!(intent.request_id.len(), 32);
                *self.request_id.lock().unwrap() = Some(intent.request_id);
                Ok(DomainRouteObservation {
                    state: DomainRouteState::TlsPending.into(),
                })
            })
        }
    }

    struct Routes {
        work: Mutex<Option<RouteWork>>,
        done: tokio::sync::watch::Sender<()>,
        request_id: Arc<Mutex<Option<String>>>,
    }

    #[async_trait::async_trait]
    impl DomainRouteStore for Routes {
        async fn claim(&self, instance: &str) -> Result<Option<RouteWork>> {
            assert_eq!(instance, "alternative-host");
            Ok(self.work.lock().unwrap().take())
        }
        async fn pause_unverified(&self, _: &RouteWork) -> Result<()> {
            unreachable!()
        }
        async fn finish(
            &self,
            work: &RouteWork,
            state: DomainRouteState,
            request: &str,
        ) -> Result<()> {
            assert_eq!(state, DomainRouteState::TlsPending);
            assert_eq!((work.assignment, work.attempt), (70, 5));
            assert_eq!(self.request_id.lock().unwrap().as_deref(), Some(request));
            self.done.send(()).unwrap();
            Ok(())
        }
    }

    #[tokio::test]
    async fn dispatches_to_the_bound_host_and_checkpoints_its_tls_receipt() {
        let request_id = Arc::new(Mutex::new(None));
        let host: Arc<dyn Provider> = Arc::new(Hosting {
            request_id: request_id.clone(),
        });
        let plugin = Plugin::bind(
            settings(Mode::Routing, Some("alternative-host")),
            "alternative-host",
            Some(&host),
        )
        .await
        .unwrap();
        let (done, stop) = tokio::sync::watch::channel(());
        let work = RouteWork {
            intent: DomainRoute {
                assignment: "70".into(),
                project: "21".into(),
                resource: "32".into(),
                hostname: "customer.example.test".into(),
                expected_generation: 4,
                ..Default::default()
            },
            challenge: None,
            publishable: true,
            assignment: 70,
            project: 21,
            attempt: 5,
            active: false,
            pause_reason: None,
        };
        let routes = Routes {
            work: Mutex::new(Some(work)),
            done,
            request_id,
        };
        tokio::time::timeout(Duration::from_secs(2), plugin.run(routes, stop))
            .await
            .unwrap()
            .unwrap();
    }
}
