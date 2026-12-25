//! What happens to connections and sign-ins, as events that carry IDs, never names, settings or
//! claims, so they're safe to queue. Each runs its listeners as it's dispatched
//! (`#[event(at_dispatch)]`), so with the `organization` feature, laravel-organization's
//! `InOrganization` runs a queued listener in the connection's organization. A listener reads
//! what it needs again, such as with [`Connection::find`](crate::Connection::find).

use laravel::event::Event;
use laravel::queue::Queueable;
use laravel::str::Uuid;

use crate::Driver;

/// A connection was set up, as a draft.
#[derive(Clone, Debug, Event, Queueable)]
#[event(at_dispatch)]
pub struct ConnectionCreated {
    pub organization_id: i64,
    pub connection_id: Uuid,
}

/// A connection was activated: people sign in with it now.
#[derive(Clone, Debug, Event, Queueable)]
#[event(at_dispatch)]
pub struct ConnectionActivated {
    pub organization_id: i64,
    pub connection_id: Uuid,
}

/// A connection was disabled: no one signs in with it now.
#[derive(Clone, Debug, Event, Queueable)]
#[event(at_dispatch)]
pub struct ConnectionDisabled {
    pub organization_id: i64,
    pub connection_id: Uuid,
}

/// Someone signed in with a connection, before the application signs them in to itself.
#[derive(Clone, Debug, Event, Queueable)]
#[event(at_dispatch)]
pub struct LoginSucceeded {
    pub organization_id: i64,
    pub connection_id: Uuid,
    pub driver: Driver,
    /// Their ID at the identity provider.
    pub subject: String,
}

/// A sign-in with a connection was refused, for the audit log or an alert on repeated failures.
#[derive(Clone, Debug, Event, Queueable)]
#[event(at_dispatch)]
pub struct LoginFailed {
    pub organization_id: i64,
    pub connection_id: Uuid,
    /// Why, as [`Error::code`](crate::Error::code) names it, such as `sso.invalid_token`.
    pub code: String,
}

/// A connection's settings or name changed.
#[derive(Clone, Debug, Event, Queueable)]
#[event(at_dispatch)]
pub struct ConnectionUpdated {
    pub organization_id: i64,
    pub connection_id: Uuid,
}

/// A connection was deleted, with its sign-ins under way and its links to users.
#[derive(Clone, Debug, Event, Queueable)]
#[event(at_dispatch)]
pub struct ConnectionDeleted {
    pub organization_id: i64,
    pub connection_id: Uuid,
}
