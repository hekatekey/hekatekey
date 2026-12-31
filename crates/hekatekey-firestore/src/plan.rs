//! Writes too many for one transaction.
//!
//! Firestore ends a transaction at 500 writes. [`Tx::planning`] runs the body
//! of a transaction against a copy in memory: it reads the database, sees its
//! own writes, and writes nothing. What it wrote is then applied in batches of
//! at most [`MAX_WRITES`], each a transaction that first checks that every
//! document it writes is still as the plan read it. That is what a single
//! transaction checks too, so a body that follows the rules of
//! [`tx`](crate::tx) is as safe here as there.
//!
//! A body says what may be written apart from the rest with [`Tx::part`], and
//! what must not be seen before the rest is there with [`Tx::begin_build`].

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use bson::{doc, serialize_to_vec, Bson, Document};
use futures_util::TryStreamExt;
use hekatekey_core::Error;
use hekatekey_identity::storage::SettingsScope;
use uuid::Uuid;

use crate::db::{db_error, micros, Db};
use crate::store::{MEMBERSHIPS, ORGANIZATIONS, SCIM_USERS, SETTINGS};
use crate::tx::{Attempts, Tx, TxError, LOCKS};
use crate::unique::{IMPORT_ORG_ID, UNIQUE};
use crate::value::{as_uuid, now, uuid};
use crate::work::{Job, Pending};

/// The most writes in one transaction. Firestore allows 500; the rest is for
/// what a batch adds, and for a margin.
pub(crate) const MAX_WRITES: usize = 400;

/// And the most bytes: Firestore allows 10 MiB.
const MAX_BYTES: usize = 8 << 20;

const IN_BATCH: usize = 30;

/// What ends the sign-ins from before a moment: that of the write, not that of
/// the plan, or it would spare those from between the two.
const ENDS_WHAT_WAS_BEFORE: [&str; 2] = ["sign_ins_since", "set_at"];

/// Fields by which a body looks for documents once per user or per client.
const INDEXED: [&str; 10] = [
    "user_id",
    "holder_id",
    "parent_id",
    "child_id",
    "group_id",
    "client_id",
    "role_id",
    "scope_id",
    "entity_id",
    "container",
];

/// A collection and an `_id`, serialized.
type Key = (String, Vec<u8>);

/// Locks on ids that count only while their owner is seen.
pub(crate) const ID_BUCKET: &str = "authz_id_bucket:";

fn bytes(value: &Bson) -> Result<Vec<u8>, Error> {
    serialize_to_vec(&doc! { "": value }).map_err(|e| Error::Internal(e.to_string()))
}

fn unsupported(what: &str) -> Error {
    Error::Internal(format!("a plan cannot evaluate {what}"))
}

/// A document the plan has read, or found missing.
#[derive(Debug)]
struct Known {
    id: Bson,
    now: Option<Document>,
}

#[derive(Debug, Default)]
struct Collection {
    known: HashMap<Vec<u8>, Known>,
    /// `_id`s by the value of an [`INDEXED`] field. One may no longer have it.
    index: HashMap<(&'static str, Vec<u8>), BTreeSet<Vec<u8>>>,
}

impl Collection {
    fn set(&mut self, id: Bson, now: Option<Document>) -> Result<(), Error> {
        let key = bytes(&id)?;
        if let Some(document) = &now {
            for field in INDEXED {
                if let Some(value) = document.get(field) {
                    let entry = self.index.entry((field, bytes(value)?));
                    entry.or_default().insert(key.clone());
                }
            }
        }
        self.known.insert(key, Known { id, now });
        Ok(())
    }

    /// The known documents with `filter`, by `_id`.
    fn matching(&self, filter: &Document) -> Result<Vec<Document>, Error> {
        let mut candidates = None;
        for field in INDEXED {
            let values = match filter.get(field) {
                None | Some(Bson::Null) => continue,
                Some(Bson::Document(within)) => match within.get("$in") {
                    Some(Bson::Array(values)) => values.clone(),
                    _ => continue,
                },
                Some(value) => vec![value.clone()],
            };
            let mut ids = BTreeSet::new();
            for value in &values {
                if let Some(found) = self.index.get(&(field, bytes(value)?)) {
                    ids.extend(found);
                }
            }
            candidates = Some(ids);
            break;
        }
        let ids = candidates.unwrap_or_else(|| self.known.keys().collect());
        let mut found = Vec::new();
        for id in ids {
            if let Some(document) = self.known.get(id).and_then(|known| known.now.as_ref()) {
                if matches(document, filter)? {
                    found.push(document.clone());
                }
            }
        }
        Ok(found)
    }
}

/// One document, from what it was to what it becomes.
#[derive(Clone, Debug)]
struct Write {
    collection: String,
    id: Bson,
    base: Option<Document>,
    next: Option<Document>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    /// Written in one transaction.
    Whole,
    /// So too, after all others.
    Late,
    /// Of a build, which nobody sees. Several transactions if it must.
    Filling(usize),
    /// What makes a build seen, in its last transaction.
    Publishing(usize),
}

#[derive(Debug)]
struct Part {
    kind: Kind,
    /// The part it is written with, itself unless both write a document.
    with: usize,
    /// Documents marked as changed, so as to conflict with who writes them.
    touched: BTreeSet<Key>,
}

/// Its place in a build of several transactions.
#[derive(Clone, Debug)]
struct Place {
    job: Job,
    first: bool,
    last: bool,
}

#[derive(Debug, Default)]
struct Batch {
    writes: Vec<Write>,
    place: Option<Place>,
}

/// Documents for one transaction, before it is known what is in it.
#[derive(Debug, Default)]
struct Piece {
    keys: BTreeSet<Key>,
    touched: BTreeSet<Key>,
    bytes: usize,
}

impl Piece {
    /// How many writes. One more is for the organization, two for a job.
    fn len(&self) -> usize {
        self.keys.union(&self.touched).count() + 3
    }

    fn fits(&self) -> bool {
        self.len() <= MAX_WRITES && self.bytes <= MAX_BYTES
    }

    fn has_room_for(&self, other: &Piece) -> bool {
        let keys = other.keys.union(&other.touched);
        let new = keys.filter(|key| !self.keys.contains(key) && !self.touched.contains(key));
        self.len() + new.count() <= MAX_WRITES && self.bytes + other.bytes <= MAX_BYTES
    }

    fn append(&mut self, other: Piece) {
        self.keys.extend(other.keys);
        self.touched.extend(other.touched);
        self.bytes += other.bytes;
    }
}

/// Put `pieces` together in as few as there can be, in order.
fn packed(pieces: Vec<Piece>) -> Vec<Piece> {
    let mut batches: Vec<Piece> = Vec::new();
    for piece in pieces {
        match batches.last_mut() {
            Some(open) if open.has_room_for(&piece) => open.append(piece),
            _ => batches.push(piece),
        }
    }
    batches
}

/// What a planning transaction has read and written.
#[derive(Debug)]
pub(crate) struct Plan {
    collections: HashMap<String, Collection>,
    /// What each written document was before, and its part.
    written: BTreeMap<Key, (Option<Document>, usize)>,
    parts: Vec<Part>,
    current: usize,
    builds: Vec<Job>,
    building: Option<usize>,
    /// The organization whose rights are changed: see [`Tx::changes_rights_in`].
    organization: Option<Key>,
}

impl Default for Plan {
    fn default() -> Self {
        let mut plan = Self {
            collections: HashMap::new(),
            written: BTreeMap::new(),
            parts: Vec::new(),
            current: 0,
            builds: Vec::new(),
            building: None,
            organization: None,
        };
        plan.begin(Kind::Whole);
        plan
    }
}

/// What a build must not write before its last transaction: it is seen, or it
/// keeps others from what is not seen yet.
fn is_published(collection: &str, id: &Bson) -> bool {
    let id = id.as_str().unwrap_or_default();
    match collection {
        ORGANIZATIONS => true,
        SETTINGS => id == SettingsScope::Global.id(),
        LOCKS => id.starts_with(ID_BUCKET),
        _ => false,
    }
}

impl Plan {
    fn collection(&mut self, name: &str) -> &mut Collection {
        self.collections.entry(name.to_string()).or_default()
    }

    /// Read what of `ids` is not known. A document read once stays as it was.
    async fn learn(&mut self, db: &Db, collection: &str, ids: &[Bson]) -> Result<(), TxError> {
        let known = &self.collection(collection).known;
        let mut missing = Vec::new();
        for id in ids {
            if !known.contains_key(&bytes(id)?) {
                missing.push(id.clone());
            }
        }
        for batch in missing.chunks(IN_BATCH) {
            let filter = match batch {
                [id] => doc! { "_id": id },
                _ => doc! { "_id": { "$in": batch } },
            };
            let found = read(db, collection, filter).await?;
            self.learned(collection, found)?;
            for id in batch {
                let known = self.collection(collection);
                if !known.known.contains_key(&bytes(id)?) {
                    known.set(id.clone(), None)?;
                }
            }
        }
        Ok(())
    }

    fn learned(&mut self, collection: &str, found: Vec<Document>) -> Result<(), Error> {
        let known = self.collection(collection);
        for document in found {
            let id = document.get("_id").cloned().unwrap_or(Bson::Null);
            if !known.known.contains_key(&bytes(&id)?) {
                known.set(id, Some(document))?;
            }
        }
        Ok(())
    }

    /// Every document with `filter`.
    pub(crate) async fn list(
        &mut self,
        db: &Db,
        collection: &str,
        filter: &Document,
    ) -> Result<Vec<Document>, TxError> {
        let ids = match filter.get("_id") {
            None => None,
            Some(Bson::Document(within)) => match within.get("$in") {
                Some(Bson::Array(ids)) if within.len() == 1 => Some(ids.clone()),
                _ => return Err(unsupported("this filter on _id").into()),
            },
            Some(id) => Some(vec![id.clone()]),
        };
        let Some(ids) = ids else {
            let found = read(db, collection, filter.clone()).await?;
            self.learned(collection, found)?;
            return Ok(self.collection(collection).matching(filter)?);
        };
        self.learn(db, collection, &ids).await?;
        let known = &self.collection(collection).known;
        let mut found = Vec::new();
        for id in &ids {
            let document = known.get(&bytes(id)?).and_then(|known| known.now.as_ref());
            if let Some(document) = document {
                if matches(document, filter)? {
                    found.push(document.clone());
                }
            }
        }
        Ok(found)
    }

    /// The document `id`, as the plan has it.
    pub(crate) async fn get(
        &mut self,
        db: &Db,
        collection: &str,
        id: &Bson,
    ) -> Result<Option<Document>, TxError> {
        self.learn(db, collection, std::slice::from_ref(id)).await?;
        let known = &self.collection(collection).known;
        Ok(known.get(&bytes(id)?).and_then(|known| known.now.clone()))
    }

    /// Make the document `id` what `next` is.
    pub(crate) async fn set(
        &mut self,
        db: &Db,
        collection: &str,
        id: Bson,
        next: Option<Document>,
    ) -> Result<(), TxError> {
        let before = self.get(db, collection, &id).await?;
        let key = (collection.to_string(), bytes(&id)?);
        let part = self.part_for(collection, &id);
        let earlier = self.written.get(&key).map(|(_, earlier)| *earlier);
        match earlier {
            None => {
                self.written.insert(key, (before, part));
            }
            Some(earlier) => {
                let part = self.join(earlier, part)?;
                if let Some(written) = self.written.get_mut(&key) {
                    written.1 = part;
                }
            }
        }
        self.collection(collection).set(id, next)?;
        Ok(())
    }

    /// Mark the document `id` as changed. Returns whether it exists.
    pub(crate) async fn touch(
        &mut self,
        db: &Db,
        collection: &str,
        id: Bson,
    ) -> Result<bool, TxError> {
        let exists = self.get(db, collection, &id).await?.is_some();
        // A lock is there when it is first taken.
        if exists || collection == LOCKS {
            let part = self.part_for(collection, &id);
            let key = (collection.to_string(), bytes(&id)?);
            self.parts[part].touched.insert(key);
        }
        Ok(exists)
    }

    /// Change the document `id` as `update` says. Returns whether it exists.
    pub(crate) async fn update(
        &mut self,
        db: &Db,
        collection: &str,
        id: Bson,
        update: &Document,
    ) -> Result<bool, TxError> {
        let Some(mut document) = self.get(db, collection, &id).await? else {
            return Ok(false);
        };
        change(&mut document, update)?;
        self.set(db, collection, id, Some(document)).await?;
        Ok(true)
    }

    fn begin(&mut self, kind: Kind) -> usize {
        let part = self.parts.len();
        self.parts.push(Part {
            kind,
            with: part,
            touched: BTreeSet::new(),
        });
        self.current = part;
        part
    }

    fn part_for(&self, collection: &str, id: &Bson) -> usize {
        let publishing = self.building.filter(|_| is_published(collection, id));
        let publishing = publishing.and_then(|build| {
            let kind = Kind::Publishing(build);
            self.parts.iter().position(|part| part.kind == kind)
        });
        publishing.unwrap_or(self.current)
    }

    /// The part that `part` is written with.
    fn whole(&self, mut part: usize) -> usize {
        while self.parts[part].with != part {
            part = self.parts[part].with;
        }
        part
    }

    /// Where a document goes that two parts write.
    fn join(&mut self, a: usize, b: usize) -> Result<usize, Error> {
        let (a, b) = (self.whole(a), self.whole(b));
        let (first, second) = (a.min(b), a.max(b));
        if first == second {
            return Ok(first);
        }
        let kind = match (self.parts[first].kind, self.parts[second].kind) {
            // Only this document waits, not all that is written with it.
            (Kind::Filling(x), Kind::Publishing(y)) if x == y => return Ok(second),
            (Kind::Publishing(x), Kind::Filling(y)) if x == y => return Ok(first),
            (Kind::Filling(x), Kind::Filling(y)) if x == y => Kind::Filling(x),
            (Kind::Whole, Kind::Whole) => Kind::Whole,
            (Kind::Whole | Kind::Late, Kind::Whole | Kind::Late) => Kind::Late,
            _ => return Err(Error::Internal("a build writes what is seen".into())),
        };
        self.parts[first].kind = kind;
        self.parts[second].with = first;
        Ok(first)
    }

    fn now(&self, key: &Key) -> Option<&Document> {
        let known = self.collections.get(&key.0)?.known.get(&key.1)?;
        known.now.as_ref()
    }

    /// The parts, each with those written with it, that change something.
    fn pieces(&self) -> Result<BTreeMap<usize, Piece>, Error> {
        let mut pieces: BTreeMap<usize, Piece> = BTreeMap::new();
        for (key, (before, part)) in &self.written {
            let next = self.now(key);
            if next == before.as_ref() || self.organization.as_ref() == Some(key) {
                continue;
            }
            let piece = pieces.entry(self.whole(*part)).or_default();
            if let Some(next) = next {
                piece.bytes += size(next)?;
            }
            piece.keys.insert(key.clone());
        }
        for (part, Part { touched, .. }) in self.parts.iter().enumerate() {
            let touched = touched.iter();
            let touched = touched.filter(|key| self.organization.as_ref() != Some(key));
            let mut touched = touched.cloned().peekable();
            if touched.peek().is_some() {
                let piece = pieces.entry(self.whole(part)).or_default();
                piece.touched.extend(touched);
            }
        }
        // What is only marked goes with nothing.
        pieces.retain(|_, piece| !piece.keys.is_empty());
        Ok(pieces)
    }

    /// The transactions that write the plan, or the size of what does not fit
    /// in one and must.
    fn batches(&self) -> Result<Result<Vec<Batch>, usize>, Error> {
        let mut pieces = self.pieces()?;
        let mut of_kind = |wanted: Kind| -> Vec<Piece> {
            let of_kind = |part: &usize| self.parts[*part].kind == wanted;
            let parts: Vec<usize> = pieces.keys().copied().filter(of_kind).collect();
            let found = parts.into_iter().map(|part| pieces.remove(&part));
            found.flatten().collect()
        };
        let mut packs: Vec<(Piece, Option<Place>)> = Vec::new();
        let mut open = of_kind(Kind::Whole);
        for (build, job) in self.builds.iter().enumerate() {
            let of_build = of_kind(Kind::Filling(build));
            let published = of_kind(Kind::Publishing(build));
            let mut all = Piece::default();
            for piece in of_build.iter().chain(&published) {
                all.keys.extend(piece.keys.iter().cloned());
                all.touched.extend(piece.touched.iter().cloned());
                all.bytes += piece.bytes;
            }
            if all.fits() {
                open.push(all);
                continue;
            }
            packs.extend(packed(open).into_iter().map(|piece| (piece, None)));
            open = Vec::new();
            let mut split = Vec::new();
            for piece in of_build {
                split.extend(self.split(piece)?);
            }
            split.extend(published);
            let of_build = packed(split);
            let count = of_build.len();
            for (at, piece) in of_build.into_iter().enumerate() {
                let place = Place {
                    job: job.clone(),
                    first: at == 0,
                    last: at + 1 == count,
                };
                packs.push((piece, Some(place)));
            }
        }
        open.extend(of_kind(Kind::Late));
        packs.extend(packed(open).into_iter().map(|piece| (piece, None)));
        if packs.is_empty() && self.organization.is_some() {
            packs.push((Piece::default(), None));
        }
        if let Some((large, _)) = packs.iter().find(|(piece, _)| !piece.fits()) {
            return Ok(Err(large.len()));
        }
        Ok(Ok(self.writes(packs)))
    }

    /// Split `piece` when it does not fit in a single transaction, keeping
    /// every `unique` sentinel atomically grouped with its owner document(s)
    /// (such as `USERS` + `SCIM_USERS` + `MEMBERSHIPS` or `OAUTH_CLIENTS`) so
    /// a `unique` claim is never committed in a separate transaction from its
    /// owner.
    fn split(&self, piece: Piece) -> Result<Vec<Piece>, Error> {
        if piece.fits() {
            return Ok(vec![piece]);
        }
        let touched = piece.touched.into_iter().map(|key| Piece {
            touched: BTreeSet::from([key]),
            ..Piece::default()
        });
        let mut pieces: Vec<Piece> = touched.collect();

        // Collect every owner referenced by a `unique` sentinel in this piece.
        let mut claimed_owners = HashSet::new();
        for key in &piece.keys {
            if key.0 == UNIQUE {
                if let Some(owner) = self
                    .document_for(key)
                    .and_then(|doc| doc.get_str("owner").ok())
                {
                    claimed_owners.insert(owner.to_string());
                }
            }
        }

        let mut owner_groups: BTreeMap<String, Piece> = BTreeMap::new();
        let mut standalone = Vec::new();
        for key in piece.keys {
            let doc_bytes = self.now(&key).map_or(Ok(0), size)?;
            if let Some(owner) = self.owner_group_for(&key, &claimed_owners) {
                let group = owner_groups.entry(owner).or_default();
                group.bytes += doc_bytes;
                group.keys.insert(key);
            } else {
                standalone.push(Piece {
                    bytes: doc_bytes,
                    keys: BTreeSet::from([key]),
                    ..Piece::default()
                });
            }
        }
        pieces.extend(owner_groups.into_values());
        pieces.extend(standalone);
        Ok(pieces)
    }

    fn document_for(&self, key: &Key) -> Option<&Document> {
        self.now(key).or_else(|| {
            self.written
                .get(key)
                .and_then(|(before, _)| before.as_ref())
        })
    }

    fn owner_group_for(&self, key: &Key, claimed_owners: &HashSet<String>) -> Option<String> {
        if claimed_owners.is_empty() {
            return None;
        }
        let document = self.document_for(key)?;
        if key.0 == UNIQUE {
            return document.get_str("owner").ok().map(str::to_string);
        }
        if let Some(id) = document.get("_id") {
            let owner = match id {
                Bson::String(text) => Some(text.clone()),
                other => as_uuid(other).map(|id| id.to_string()),
            };
            if let Some(owner) = owner.filter(|owner| claimed_owners.contains(owner)) {
                return Some(owner);
            }
        }
        if matches!(key.0.as_str(), SCIM_USERS | MEMBERSHIPS) {
            if let Some(user_id) = document.get("user_id").and_then(as_uuid) {
                let owner = user_id.to_string();
                if claimed_owners.contains(&owner) {
                    return Some(owner);
                }
            }
        }
        None
    }

    fn writes(&self, packs: Vec<(Piece, Option<Place>)>) -> Vec<Batch> {
        // What is written more than once, as the last batch left it.
        let mut left: HashMap<Key, Option<Document>> = HashMap::new();
        let mut batches = Vec::new();
        for (piece, place) in packs {
            let import_org = place.as_ref().and_then(|place| match place.job {
                Job::Import(org_id, _) => Some(org_id),
                _ => None,
            });
            let mut writes = Vec::new();
            let mut keys: BTreeSet<&Key> = piece.keys.union(&piece.touched).collect();
            keys.extend(&self.organization);
            for key in keys {
                let known = self.collections.get(&key.0);
                let Some(known) = known.and_then(|known| known.known.get(&key.1)) else {
                    continue;
                };
                let before = self.written.get(key).map(|(before, _)| before);
                let base = left.get(key).or(before).unwrap_or(&known.now).clone();
                let is_organization = self.organization.as_ref() == Some(key);
                let mut next =
                    if piece.keys.contains(key) || is_organization && !left.contains_key(key) {
                        with_rev_after(base.as_ref(), known.now.clone())
                    } else {
                        let Some(next) = touched(&key.0, &known.id, base.as_ref()) else {
                            continue;
                        };
                        Some(next)
                    };
                if let (Some(org_id), Some(next_doc)) = (import_org, next.as_mut()) {
                    if key.0 == UNIQUE && base.is_none() && !next_doc.contains_key(IMPORT_ORG_ID) {
                        next_doc.insert(IMPORT_ORG_ID, uuid(org_id));
                    }
                }
                left.insert(key.clone(), next.clone());
                writes.push(Write {
                    collection: key.0.clone(),
                    id: known.id.clone(),
                    base,
                    next,
                });
            }
            batches.push(Batch { writes, place });
        }
        batches
    }
}

fn size(document: &Document) -> Result<usize, Error> {
    let bytes = serialize_to_vec(document).map_err(|e| Error::Internal(e.to_string()))?;
    Ok(bytes.len())
}

fn rev(document: Option<&Document>) -> Option<i64> {
    document?.get("rev")?.as_i64()
}

/// `next`, whose `rev` never goes back.
fn with_rev_after(base: Option<&Document>, next: Option<Document>) -> Option<Document> {
    let mut next = next?;
    if let Some(before) = rev(base) {
        if rev(Some(&next)).is_none_or(|now| now <= before) {
            next.insert("rev", before + 1);
        }
    }
    Some(next)
}

/// `base`, marked as changed. A lock is there when it is first taken.
fn touched(collection: &str, id: &Bson, base: Option<&Document>) -> Option<Document> {
    let mut next = match base {
        Some(base) => base.clone(),
        None if collection == LOCKS => doc! { "_id": id },
        None => return None,
    };
    next.insert("rev", rev(base).unwrap_or(0) + 1);
    if collection == ORGANIZATIONS {
        next.insert("authz_rev", uuid(Uuid::new_v4()));
    }
    Some(next)
}

async fn read(db: &Db, collection: &str, filter: Document) -> Result<Vec<Document>, TxError> {
    let documents = db.collection::<Document>(collection);
    Ok(documents.find(filter).await?.try_collect().await?)
}

/// What applying a plan came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Applied {
    Done,
    /// A document changed since the plan read it, before anything was written.
    /// Nor is there anything left of a build that was not finished.
    Stale,
    /// As [`Self::Stale`], after a part was written.
    Interrupted,
    /// Nothing was written: a part has this many writes, more than a
    /// transaction can.
    TooLarge(usize),
}

impl Tx {
    /// A transaction that only plans its writes.
    pub(crate) async fn planning(db: &Db) -> Result<Tx, Error> {
        let session = db.client().start_session().await.map_err(db_error)?;
        Ok(Tx {
            db: db.clone(),
            session,
            plan: Some(Box::default()),
        })
    }

    /// Begin a part: what is written from here to the next one is written
    /// whole, but may be seen before or without the rest. Two parts that write
    /// the same document are one. Meaningful only in a plan: a transaction is
    /// one part.
    pub(crate) fn part(&mut self) {
        if let Some(plan) = &mut self.plan {
            plan.begin(plan.building.map_or(Kind::Whole, Kind::Filling));
        }
    }

    /// Write the part begun last after all the others.
    pub(crate) fn write_late(&mut self) {
        if let Some(plan) = &mut self.plan {
            let part = plan.whole(plan.current);
            if plan.parts[part].kind == Kind::Whole {
                plan.parts[part].kind = Kind::Late;
            }
        }
    }

    /// Who may do what in the organization changes: each batch marks that, as
    /// [`authorization_changed`](crate::store::org::authorization_changed)
    /// does, and is stale when another has.
    pub(crate) fn changes_rights_in(&mut self, org_id: Uuid) -> Result<(), Error> {
        if let Some(plan) = &mut self.plan {
            plan.organization = Some((ORGANIZATIONS.to_string(), bytes(&uuid(org_id))?));
        }
        Ok(())
    }

    /// Begin a build: nobody sees what is written until [`Self::publish`].
    /// If it takes several transactions, `job` is there to delete it until the
    /// last one. Returns `false` within a build.
    pub(crate) fn begin_build(&mut self, job: Job) -> bool {
        let Some(plan) = self.plan.as_mut().filter(|plan| plan.building.is_none()) else {
            return false;
        };
        let build = plan.builds.len();
        plan.builds.push(job);
        plan.building = Some(build);
        plan.begin(Kind::Publishing(build));
        plan.begin(Kind::Filling(build));
        true
    }

    /// End a build with what is written from here to the next part.
    pub(crate) fn publish(&mut self) {
        if let Some(plan) = &mut self.plan {
            if let Some(build) = plan.building.take() {
                let kind = Kind::Publishing(build);
                let part = plan.parts.iter().position(|part| part.kind == kind);
                plan.current = part.unwrap_or(plan.current);
            }
        }
    }

    /// Whether what was planned can be written.
    pub(crate) fn check_size(&self) -> Result<Applied, Error> {
        let batches = self.plan.as_ref().map(|plan| plan.batches()).transpose()?;
        Ok(match batches {
            Some(Err(writes)) => Applied::TooLarge(writes),
            _ => Applied::Done,
        })
    }

    /// Write what was planned.
    pub(crate) async fn apply(self) -> Result<Applied, Error> {
        let Tx { db, plan, .. } = self;
        let Some(plan) = plan else {
            return Err(Error::Internal("not a plan".into()));
        };
        match plan.batches()? {
            Ok(batches) => apply(&db, &batches).await,
            Err(writes) => Ok(Applied::TooLarge(writes)),
        }
    }
}

async fn apply(db: &Db, batches: &[Batch]) -> Result<Applied, Error> {
    // What is left after a build that was not finished is not counted.
    let (mut written, mut before_build) = (false, false);
    let mut building: Option<Pending> = None;
    for batch in batches {
        if batch.place.as_ref().is_some_and(|place| place.first) {
            before_build = written;
        }
        match apply_batch(db, batch, building.as_ref()).await {
            Ok(Some(job)) => {
                building = job;
                written = true;
            }
            failed => {
                if let Some(job) = building.take() {
                    job.start(db).await;
                    written = before_build;
                }
                failed?;
                return Ok(if written {
                    Applied::Interrupted
                } else {
                    Applied::Stale
                });
            }
        }
    }
    Ok(Applied::Done)
}

/// Write `batch`, and return the job of the build it leaves unfinished. `None`
/// when a document is not as it was.
async fn apply_batch(
    db: &Db,
    batch: &Batch,
    building: Option<&Pending>,
) -> Result<Option<Option<Pending>>, Error> {
    let mut attempts = Attempts::new(db).await?;
    loop {
        let tx: &mut Tx = attempts.begin().await?;
        let outcome: Result<Result<Option<Pending>, ()>, TxError> = async {
            let job = match (&batch.place, building) {
                (Some(place), _) if place.first => Some(place.job.clone().leave(tx).await?),
                (Some(place), Some(job)) => {
                    let ours = if place.last {
                        job.cancel_if_untouched(tx).await?
                    } else {
                        job.put_off(tx).await?
                    };
                    if !ours {
                        return Ok(Err(()));
                    }
                    (!place.last).then(|| job.clone())
                }
                _ => None,
            };
            let written = write(tx, &batch.writes).await?;
            Ok(if written { Ok(job) } else { Err(()) })
        }
        .await;
        if let Some(done) = attempts.end_with(outcome).await? {
            return Ok(done.ok());
        }
    }
}

fn as_of_now(write: &Write) -> Option<Document> {
    let mut next = write.next.clone()?;
    for name in ENDS_WHAT_WAS_BEFORE {
        let before = write.base.as_ref().and_then(|base| base.get(name));
        match next.get(name) {
            Some(Bson::Int64(planned)) if next.get(name) != before => {
                let moment = micros(now()).max(*planned);
                next.insert(name, moment);
            }
            _ => {}
        }
    }
    Some(next)
}

/// Returns `false` when a document is not as it was.
async fn write(tx: &mut Tx, writes: &[Write]) -> Result<bool, TxError> {
    let mut collections: BTreeMap<&str, Vec<&Write>> = BTreeMap::new();
    for write in writes {
        let of_collection = collections.entry(&write.collection).or_default();
        of_collection.push(write);
    }
    for (collection, writes) in collections {
        let (inserts, others): (Vec<&Write>, Vec<&Write>) =
            writes.into_iter().partition(|write| write.base.is_none());
        let inserts = inserts.into_iter().filter_map(as_of_now);
        let inserts: Vec<Document> = inserts.collect();
        if !inserts.is_empty() && !tx.insert_all(collection, inserts).await? {
            return Ok(false);
        }
        for writes in others.chunks(IN_BATCH) {
            let ids: Vec<&Bson> = writes.iter().map(|write| &write.id).collect();
            let found = tx.list(collection, doc! { "_id": { "$in": ids } }).await?;
            let mut deleted = Vec::new();
            for write in writes {
                let found = found.iter().find(|d| d.get("_id") == Some(&write.id));
                if found != write.base.as_ref() {
                    return Ok(false);
                }
                match as_of_now(write) {
                    Some(next) => tx.put(collection, write.id.clone(), next).await?,
                    None => deleted.push(write.id.clone()),
                }
            }
            if !deleted.is_empty() {
                let deleted = doc! { "_id": { "$in": deleted } };
                tx.delete(collection, deleted).await?;
            }
        }
    }
    Ok(true)
}

pub(crate) fn field<'a>(document: &'a Document, path: &str) -> Option<&'a Bson> {
    match path.split_once('.') {
        None => document.get(path),
        Some((first, rest)) => field(document.get(first)?.as_document()?, rest),
    }
}

/// How two values of the same type compare. A number is one type.
pub(crate) fn order(a: &Bson, b: &Bson) -> Option<Ordering> {
    let integer = |value: &Bson| match value {
        Bson::Int32(value) => Some(i64::from(*value)),
        Bson::Int64(value) => Some(*value),
        _ => None,
    };
    match (a, b) {
        (Bson::String(a), Bson::String(b)) => Some(a.cmp(b)),
        (Bson::Boolean(a), Bson::Boolean(b)) => Some(a.cmp(b)),
        (Bson::DateTime(a), Bson::DateTime(b)) => Some(a.cmp(b)),
        (Bson::Binary(a), Bson::Binary(b)) => Some(
            a.bytes
                .len()
                .cmp(&b.bytes.len())
                .then_with(|| u8::from(a.subtype).cmp(&u8::from(b.subtype)))
                .then_with(|| a.bytes.cmp(&b.bytes)),
        ),
        (a, b) => Some(integer(a)?.cmp(&integer(b)?)),
    }
}

fn equal(a: Option<&Bson>, b: &Bson) -> bool {
    match (a, b) {
        (None | Some(Bson::Null), b) => *b == Bson::Null,
        (Some(Bson::Array(values)), b) if !matches!(b, Bson::Array(_)) => {
            values.iter().any(|value| equal(Some(value), b))
        }
        (Some(a), b) => a == b || order(a, b) == Some(Ordering::Equal),
    }
}

/// Whether `document` has `filter`, for the operators this crate's
/// transactions use.
pub(crate) fn matches(document: &Document, filter: &Document) -> Result<bool, Error> {
    for (name, wanted) in filter {
        let matched = match (name.as_str(), wanted) {
            ("$and" | "$or", Bson::Array(filters)) => {
                let mut every = Vec::new();
                for filter in filters {
                    let filter = filter.as_document();
                    let filter = filter.ok_or_else(|| unsupported("this filter"))?;
                    every.push(matches(document, filter)?);
                }
                if name == "$and" {
                    every.iter().all(|matched| *matched)
                } else {
                    every.contains(&true)
                }
            }
            (name, _) if name.starts_with('$') => return Err(unsupported(name)),
            (name, Bson::Document(tests)) if tests.keys().any(|test| test.starts_with('$')) => {
                let value = field(document, name);
                let mut all = true;
                for (test, wanted) in tests {
                    all &= passes(value, test, wanted)?;
                }
                all
            }
            (name, wanted) => equal(field(document, name), wanted),
        };
        if !matched {
            return Ok(false);
        }
    }
    Ok(true)
}

fn passes(value: Option<&Bson>, test: &str, wanted: &Bson) -> Result<bool, Error> {
    let compared = || value.and_then(|value| order(value, wanted));
    Ok(match (test, wanted) {
        ("$eq", wanted) => equal(value, wanted),
        ("$ne", wanted) => !equal(value, wanted),
        ("$in", Bson::Array(any)) => any.iter().any(|wanted| equal(value, wanted)),
        ("$exists", Bson::Boolean(exists)) => value.is_some() == *exists,
        ("$lt", _) => compared() == Some(Ordering::Less),
        ("$lte", _) => matches!(compared(), Some(Ordering::Less | Ordering::Equal)),
        ("$gt", _) => compared() == Some(Ordering::Greater),
        ("$gte", _) => matches!(compared(), Some(Ordering::Greater | Ordering::Equal)),
        (test, _) => return Err(unsupported(test)),
    })
}

/// Change `document` as `update` says.
pub(crate) fn change(document: &mut Document, update: &Document) -> Result<(), Error> {
    change_with_insert(document, update, false)
}

pub(crate) fn change_with_insert(
    document: &mut Document,
    update: &Document,
    inserting: bool,
) -> Result<(), Error> {
    for (operator, fields) in update {
        let fields = fields.as_document();
        let fields = fields.ok_or_else(|| unsupported("this update"))?;
        for (name, value) in fields {
            if name.contains('.') {
                return Err(unsupported("an update of a nested field"));
            }
            match operator.as_str() {
                "$set" => {
                    document.insert(name, value.clone());
                }
                "$setOnInsert" if inserting => {
                    document.insert(name, value.clone());
                }
                "$setOnInsert" => {}
                "$unset" => {
                    document.remove(name);
                }
                "$inc" => {
                    let by = value.as_i64().ok_or_else(|| unsupported("this $inc"))?;
                    let now = match document.get(name) {
                        None => 0,
                        Some(now) => now.as_i64().ok_or_else(|| unsupported("this $inc"))?,
                    };
                    document.insert(name, now + by);
                }
                "$min" => {
                    if field(document, name)
                        .is_none_or(|current| order(current, value) == Some(Ordering::Greater))
                    {
                        document.insert(name, value.clone());
                    }
                }
                "$max" => {
                    if field(document, name)
                        .is_none_or(|current| order(current, value) == Some(Ordering::Less))
                    {
                        document.insert(name, value.clone());
                    }
                }
                "$pull" => {
                    if let Some(Bson::Array(values)) = document.get_mut(name) {
                        values.retain(|current| !equal(Some(current), value));
                    }
                }
                operator => return Err(unsupported(operator)),
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_filter_matches_as_the_database_does() {
        let document = doc! { "a": 1_i64, "b": null, "c": { "d": "x" }, "e": ["y", "z"] };
        for (filter, matched) in [
            (doc! {}, true),
            (doc! { "a": 1_i32, "b": null, "missing": null }, true),
            (doc! { "a": { "$lt": 2_i64, "$gte": 1_i64 } }, true),
            (doc! { "a": { "$gt": 1_i64 } }, false),
            // Nothing is less than a null, nor a null than anything.
            (doc! { "b": { "$lt": 2_i64 } }, false),
            (doc! { "c.d": { "$in": ["w", "x"] } }, true),
            (doc! { "e": "z" }, true),
            (doc! { "$or": [{ "a": 2_i64 }, { "c.d": "x" }] }, true),
            (doc! { "$and": [{ "a": 1_i64 }, { "c.d": "w" }] }, false),
            (
                doc! { "b": { "$exists": true }, "f": { "$exists": false } },
                true,
            ),
            (doc! { "a": { "$ne": 1_i64 } }, false),
        ] {
            assert_eq!(matches(&document, &filter).unwrap(), matched, "{filter}");
        }
        assert!(matches(&document, &doc! { "a": { "$mod": [2, 0] } }).is_err());
    }

    #[test]
    fn an_update_changes_as_the_database_does() {
        let mut document = doc! { "_id": 1, "a": 1_i64, "b": "x" };
        let update = doc! {
            "$set": { "c": true },
            "$unset": { "b": "" },
            "$inc": { "a": 2_i64, "rev": 1_i64 },
        };
        change(&mut document, &update).unwrap();
        assert_eq!(
            document,
            doc! { "_id": 1, "a": 3_i64, "c": true, "rev": 1_i64 }
        );
        assert!(change(&mut document, &doc! { "$push": { "d": 1 } }).is_err());
    }

    fn plan_of(parts: &[(Kind, usize)]) -> Plan {
        let mut plan = Plan {
            builds: vec![Job::Groups(vec![Uuid::nil()])],
            ..Plan::default()
        };
        for (at, (kind, count)) in parts.iter().enumerate() {
            let part = plan.begin(*kind);
            for n in 0..*count {
                let id = Bson::String(format!("{at}:{n}"));
                let key = ("things".to_string(), bytes(&id).unwrap());
                plan.written.insert(key, (None, part));
                let next = Some(doc! { "_id": &id });
                plan.collection("things").set(id, next).unwrap();
            }
        }
        plan
    }

    fn sizes(plan: &Plan) -> Vec<usize> {
        let batches = plan.batches().unwrap().unwrap();
        batches.iter().map(|batch| batch.writes.len()).collect()
    }

    #[test]
    fn a_part_is_never_split() {
        assert_eq!(sizes(&plan_of(&[(Kind::Whole, 150); 5])), [300, 300, 150]);
        let late = [(Kind::Late, 1), (Kind::Whole, 390), (Kind::Whole, 390)];
        assert_eq!(sizes(&plan_of(&late)), [390, 391]);
        let too_large = plan_of(&[(Kind::Whole, 500)]).batches().unwrap();
        assert_eq!(too_large.err(), Some(503));
    }

    #[test]
    fn a_build_is_split_and_published_last() {
        let plan = plan_of(&[
            (Kind::Whole, 10),
            (Kind::Publishing(0), 1),
            (Kind::Filling(0), 1000),
        ]);
        let batches = plan.batches().unwrap().unwrap();
        assert!(batches.iter().all(|batch| batch.writes.len() <= MAX_WRITES));
        assert!(batches[0].place.is_none());
        let last = batches.last().unwrap();
        assert!(last.place.as_ref().is_some_and(|place| place.last));
        let published = Bson::String("1:0".into());
        assert!(last.writes.iter().any(|write| write.id == published));
        let small = plan_of(&[(Kind::Publishing(0), 1), (Kind::Filling(0), 10)]);
        assert_eq!(sizes(&small), [11]);
    }

    #[test]
    fn parts_that_write_the_same_document_are_one() {
        let mut plan = plan_of(&[(Kind::Whole, 1), (Kind::Whole, 1), (Kind::Late, 1)]);
        assert_eq!(plan.join(1, 3).unwrap(), 1);
        assert_eq!(plan.whole(3), 1);
        assert_eq!(plan.parts[1].kind, Kind::Late);
        assert_eq!(plan.pieces().unwrap()[&1].keys.len(), 2);
    }

    #[test]
    fn what_several_batches_mark_is_checked_as_the_last_one_left_it() {
        let mut plan = plan_of(&[(Kind::Whole, 390), (Kind::Whole, 390)]);
        let lock = bytes(&Bson::from("x")).unwrap();
        plan.collection(LOCKS).set("x".into(), None).unwrap();
        for part in [1, 2] {
            let key = (LOCKS.to_string(), lock.clone());
            plan.parts[part].touched.insert(key);
        }
        let batches = plan.batches().unwrap().unwrap();
        let of_lock = |batch: &Batch| {
            let mut locks = batch.writes.iter().filter(|w| w.collection == LOCKS);
            locks.next().cloned().unwrap()
        };
        let (first, second) = (of_lock(&batches[0]), of_lock(&batches[1]));
        assert_eq!((first.base, rev(first.next.as_ref())), (None, Some(1)));
        assert_eq!(
            (rev(second.base.as_ref()), rev(second.next.as_ref())),
            (Some(1), Some(2))
        );
    }

    #[test]
    fn large_filling_split_keeps_unique_claims_with_their_owner_documents() {
        let org_id = Uuid::new_v4();
        let mut plan = Plan {
            builds: vec![Job::Import(org_id, "acme".into())],
            ..Plan::default()
        };
        let pub_part = plan.begin(Kind::Publishing(0));
        let org_key = (ORGANIZATIONS.to_string(), bytes(&uuid(org_id)).unwrap());
        plan.written.insert(org_key, (None, pub_part));
        plan.collection(ORGANIZATIONS)
            .set(uuid(org_id), Some(doc! { "_id": uuid(org_id) }))
            .unwrap();

        // Single oversized Filling part with 150 users x 5 docs = 750 writes (> MAX_WRITES).
        let fill_part = plan.begin(Kind::Filling(0));
        let mut user_ids = Vec::new();
        for idx in 0..150 {
            let user_id = Uuid::now_v7();
            let owner = user_id.to_string();
            user_ids.push(user_id);

            let email_claim = Bson::String(format!("email:h-{idx}"));
            let uname_claim = Bson::String(format!("user_name:h-{idx}"));
            let member_id = Bson::String(format!("{org_id}:{user_id}"));

            for (coll, id, doc) in [
                (
                    UNIQUE,
                    email_claim.clone(),
                    doc! { "_id": &email_claim, "owner": &owner },
                ),
                (
                    UNIQUE,
                    uname_claim.clone(),
                    doc! { "_id": &uname_claim, "owner": &owner },
                ),
                (
                    crate::store::USERS,
                    uuid(user_id),
                    doc! { "_id": uuid(user_id), "email": format!("u{idx}@example.com") },
                ),
                (
                    SCIM_USERS,
                    member_id.clone(),
                    doc! { "_id": &member_id, "org_id": uuid(org_id), "user_id": uuid(user_id) },
                ),
                (
                    MEMBERSHIPS,
                    member_id.clone(),
                    doc! { "_id": &member_id, "org_id": uuid(org_id), "user_id": uuid(user_id) },
                ),
            ] {
                let key = (coll.to_string(), bytes(&id).unwrap());
                plan.written.insert(key, (None, fill_part));
                plan.collection(coll).set(id, Some(doc)).unwrap();
            }
        }

        let batches = plan.batches().unwrap().unwrap();
        assert!(batches.len() >= 2, "expected split across multiple batches");
        assert!(batches.iter().all(|b| b.writes.len() <= MAX_WRITES));

        // Every user's unique claims, USERS, SCIM_USERS, and MEMBERSHIPS must land in the SAME batch,
        // and every newly-inserted UNIQUE sentinel must be stamped with `import_org_id`.
        for (idx, user_id) in user_ids.iter().enumerate() {
            let email_id = Bson::String(format!("email:h-{idx}"));
            let uname_id = Bson::String(format!("user_name:h-{idx}"));
            let member_id = Bson::String(format!("{org_id}:{user_id}"));

            let find_batch = |coll: &str, id: &Bson| -> usize {
                batches
                    .iter()
                    .position(|b| b.writes.iter().any(|w| w.collection == coll && &w.id == id))
                    .expect("write must appear in a batch")
            };

            let b_email = find_batch(UNIQUE, &email_id);
            let b_uname = find_batch(UNIQUE, &uname_id);
            let b_user = find_batch(crate::store::USERS, &uuid(*user_id));
            let b_scim = find_batch(SCIM_USERS, &member_id);
            let b_member = find_batch(MEMBERSHIPS, &member_id);

            assert_eq!(b_email, b_user, "email sentinel split from USERS");
            assert_eq!(b_uname, b_user, "user_name sentinel split from USERS");
            assert_eq!(b_scim, b_user, "SCIM_USERS split from USERS");
            assert_eq!(b_member, b_user, "MEMBERSHIPS split from USERS");

            let email_write = batches[b_email]
                .writes
                .iter()
                .find(|w| w.collection == UNIQUE && w.id == email_id)
                .unwrap();
            assert_eq!(
                email_write.next.as_ref().and_then(|d| d.get(IMPORT_ORG_ID)),
                Some(&uuid(org_id))
            );
        }
    }
}
