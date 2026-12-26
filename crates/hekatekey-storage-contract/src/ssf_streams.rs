//! Who may change a Shared Signals stream's status, and how many subjects it
//! may name.

use hekatekey_identity::ssf::store::{
    DeliveryMethod, NewStream, StatusActor, Stream, StreamProperties,
};
use hekatekey_identity::ssf::stream::{generate_stream_id, StreamStatus};
use hekatekey_identity::ssf::subject::SubjectIdentifier;
use uuid::Uuid;

use crate::SsfStores as Stores;

async fn stream(stores: &Stores) -> String {
    let org = stores.orgs.create_organization("Acme").await.unwrap();
    let receiver_id = Uuid::now_v7();
    let new = NewStream {
        stream_id: generate_stream_id(),
        org_id: org.org_id,
        receiver_id,
        audience: receiver_id.to_string(),
        properties: StreamProperties {
            events_requested: Vec::new(),
            events_delivered: Vec::new(),
            delivery_method: DeliveryMethod::Poll,
            endpoint_url: None,
            push_authorization: None,
            description: None,
        },
    };
    let created = stores.ssf.create_stream(new, 1).await.unwrap().unwrap();
    assert!(!created.stopped_by_administrator);
    created.stream_id
}

async fn set(
    stores: &Stores,
    stream: &str,
    status: StreamStatus,
    by: StatusActor,
) -> Option<Stream> {
    stores
        .ssf
        .set_status(stream, status, None, by, None)
        .await
        .unwrap()
}

pub async fn a_receiver_never_resumes_a_stream_an_administrator_stopped(stores: &Stores) {
    use StatusActor::{Administrator, Receiver};
    use StreamStatus::{Disabled, Enabled, Paused};
    let id = stream(stores).await;

    for status in [Paused, Disabled, Enabled] {
        let changed = set(stores, &id, status, Receiver).await.unwrap();
        assert_eq!(changed.status, status);
        assert!(!changed.stopped_by_administrator);
    }
    for stopped in [Paused, Disabled] {
        let changed = set(stores, &id, stopped, Administrator).await.unwrap();
        assert!(changed.stopped_by_administrator);
        for wanted in [Enabled, Paused, Disabled] {
            assert_eq!(set(stores, &id, wanted, Receiver).await, None);
        }
        let kept = stores.ssf.get_stream(&id).await.unwrap().unwrap();
        assert_eq!(kept.status, stopped);
        assert!(kept.stopped_by_administrator);
    }
    let enabled = set(stores, &id, Enabled, Administrator).await.unwrap();
    assert!(!enabled.stopped_by_administrator);
    assert!(set(stores, &id, Paused, Receiver).await.is_some());

    for by in [Receiver, Administrator] {
        let unknown = stores.ssf.set_status("unknown", Paused, None, by, None);
        assert!(unknown.await.unwrap_err().is_not_found());
    }
}

pub async fn a_receiver_and_an_administrator_at_once_leave_the_stream_stopped(stores: &Stores) {
    use StatusActor::{Administrator, Receiver};
    use StreamStatus::{Disabled, Enabled};
    let id = stream(stores).await;
    for _ in 0..10 {
        tokio::join!(
            set(stores, &id, Enabled, Receiver),
            set(stores, &id, Disabled, Administrator),
            set(stores, &id, Enabled, Receiver),
        );
        let kept = stores.ssf.get_stream(&id).await.unwrap().unwrap();
        assert_eq!(kept.status, Disabled);
        assert!(kept.stopped_by_administrator);
        set(stores, &id, Enabled, Administrator).await.unwrap();
    }
}

pub async fn a_stream_names_a_bounded_number_of_subjects(stores: &Stores) {
    let id = stream(stores).await;
    let ssf = &stores.ssf;
    let [ada, bob, eve] = ["ada@a.test", "bob@a.test", "eve@a.test"].map(SubjectIdentifier::email);

    assert!(ssf.set_subject(&id, &ada, true, 2).await.unwrap());
    assert!(ssf.set_subject(&id, &bob, false, 2).await.unwrap());
    for included in [true, false] {
        assert!(!ssf.set_subject(&id, &eve, included, 2).await.unwrap());
    }
    // One the stream names already is changed, also at the limit.
    assert!(ssf.set_subject(&id, &ada, false, 2).await.unwrap());
    let named = ssf.list_subjects(&id).await.unwrap();
    assert_eq!(named.len(), 2);
    assert!(named.iter().all(|subject| !subject.included));

    let unknown = ssf.set_subject("unknown", &ada, true, 2).await;
    assert!(unknown.unwrap_err().is_not_found());
}

pub async fn subjects_added_at_once_stay_within_the_limit(stores: &Stores) {
    let id = stream(stores).await;
    let tasks: Vec<_> = (0..8)
        .map(|n| {
            let (ssf, id) = (stores.ssf.clone(), id.clone());
            tokio::spawn(async move {
                let subject = SubjectIdentifier::email(&format!("user{n}@a.test"));
                ssf.set_subject(&id, &subject, true, 3).await.unwrap()
            })
        })
        .collect();
    let mut stored = 0;
    for task in tasks {
        stored += usize::from(task.await.unwrap());
    }
    assert_eq!(stored, 3);
    assert_eq!(stores.ssf.list_subjects(&id).await.unwrap().len(), 3);
}
