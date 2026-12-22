//! The requests between plugins, which `neptune-defi` passes on.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::Mutex;
use std::time::Duration;

use neptune_defi::plugin::Answer;
use neptune_defi::plugin::Request;
use neptune_defi::plugin::Response;
use neptune_defi::plugin::ToPlugin;
use tokio::sync::mpsc;
use tokio::task::AbortHandle;

/// How long a plugin has to answer a request.
pub(crate) const ANSWER_LIMIT: Duration = Duration::from_secs(60);

/// How many requests a plugin may have to answer at once.
const MAX_UNANSWERED: usize = 64;

/// The plugins connected, and the requests between them that have no response
/// yet.
#[derive(Debug, Clone)]
pub(crate) struct Relay {
    inner: Arc<Mutex<Inner>>,
    answer_limit: Duration,
}

#[derive(Debug, Default)]
struct Inner {
    /// The plugins connected, by name.
    plugins: HashMap<String, Member>,

    /// The requests passed on, by the ids that `neptune-defi` gave them.
    unanswered: HashMap<u64, Unanswered>,

    /// The last id given, to a connection or a request.
    last_id: u64,
}

/// A plugin connected.
#[derive(Debug, Clone)]
struct Member {
    /// What tells this connection from an earlier one of the same name.
    connection: u64,
    outgoing: mpsc::UnboundedSender<ToPlugin>,
}

/// A request that was passed on and has no response yet.
#[derive(Debug)]
struct Unanswered {
    asker: Member,

    /// The id that the asker gave the request.
    asked_as: u64,

    /// The connection of the plugin that was asked.
    answerer: u64,

    /// The task that ends the wait.
    timer: AbortHandle,
}

impl Unanswered {
    fn resolve(self, answer: Answer) {
        self.timer.abort();
        respond(&self.asker.outgoing, self.asked_as, answer);
    }
}

/// A plugin's place among those connected. Dropping it, as its connection
/// closes, frees the name, and fails the requests that wait for its answer.
#[derive(Debug)]
pub(crate) struct Seat {
    relay: Relay,
    name: String,
    member: Member,
}

fn respond(outgoing: &mpsc::UnboundedSender<ToPlugin>, id: u64, answer: Answer) {
    // An asker that disconnected needs no answer.
    let _ = outgoing.send(ToPlugin::Response(Response { id, answer }));
}

impl Relay {
    /// A relay without plugins, which waits `answer_limit` for an answer.
    pub(crate) fn new(answer_limit: Duration) -> Self {
        Self {
            inner: Arc::default(),
            answer_limit,
        }
    }

    /// Connect the plugin `name`, unless one of that name is connected. What it
    /// must be sent arrives on the receiver.
    pub(crate) fn join(
        &self,
        name: &str,
    ) -> Result<(Seat, mpsc::UnboundedReceiver<ToPlugin>), String> {
        let mut inner = self.inner.lock().unwrap();
        if inner.plugins.contains_key(name) {
            return Err(format!("a plugin named {name:?} is connected already"));
        }

        // Unbounded, but a plugin has at most `MAX_UNANSWERED` requests to
        // answer, and gets one response for each of its own.
        let (outgoing, to_send) = mpsc::unbounded_channel();
        let member = Member {
            connection: inner.next_id(),
            outgoing,
        };
        inner.plugins.insert(name.to_owned(), member.clone());
        let seat = Seat {
            relay: self.clone(),
            name: name.to_owned(),
            member,
        };
        Ok((seat, to_send))
    }

    fn time_out(&self, id: u64) {
        let unanswered = self.inner.lock().unwrap().unanswered.remove(&id);
        if let Some(unanswered) = unanswered {
            unanswered.resolve(Answer::Error(
                "the plugin did not answer in time".to_owned(),
            ));
        }
    }
}

impl Inner {
    fn next_id(&mut self) -> u64 {
        self.last_id += 1;
        self.last_id
    }
}

impl Seat {
    /// Pass this plugin's request `id` on to the plugin `to`, or answer that it
    /// cannot be.
    pub(crate) fn ask(&self, id: u64, to: &str, body: String) {
        let refuse = |error| respond(&self.member.outgoing, id, Answer::Error(error));

        let mut inner = self.relay.inner.lock().unwrap();
        let Some(answerer) = inner.plugins.get(to).cloned() else {
            return refuse(format!("no plugin named {to:?} is connected"));
        };
        let has_to_answer = |request: &&Unanswered| request.answerer == answerer.connection;
        if inner.unanswered.values().filter(has_to_answer).count() >= MAX_UNANSWERED {
            return refuse(format!("the plugin {to:?} has too many requests to answer"));
        }

        let passed_as = inner.next_id();
        let timer = tokio::spawn({
            let relay = self.relay.clone();
            async move {
                tokio::time::sleep(relay.answer_limit).await;
                relay.time_out(passed_as);
            }
        });
        let unanswered = Unanswered {
            asker: self.member.clone(),
            asked_as: id,
            answerer: answerer.connection,
            timer: timer.abort_handle(),
        };
        inner.unanswered.insert(passed_as, unanswered);

        // If the answerer is disconnecting, its seat fails the request.
        let _ = answerer.outgoing.send(ToPlugin::Request(Request {
            id: passed_as,
            from: self.name.clone(),
            body,
        }));
    }

    /// Pass this plugin's response on, if it answers a request that this plugin
    /// was asked and that still waits.
    pub(crate) fn answer(&self, Response { id, answer }: Response) {
        let mut inner = self.relay.inner.lock().unwrap();
        let was_asked = |request: &Unanswered| request.answerer == self.member.connection;
        if inner.unanswered.get(&id).is_some_and(was_asked) {
            let unanswered = inner.unanswered.remove(&id);
            unanswered.expect("it was just found").resolve(answer);
        }
    }
}

impl Drop for Seat {
    fn drop(&mut self) {
        let mut inner = self.relay.inner.lock().unwrap();
        inner.plugins.remove(&self.name);

        let connection = self.member.connection;
        let of_this = |_: &u64, request: &mut Unanswered| {
            request.answerer == connection || request.asker.connection == connection
        };
        for (_, unanswered) in inner.unanswered.extract_if(of_this) {
            let error = format!("the plugin {:?} disconnected", self.name);
            unanswered.resolve(Answer::Error(error));
        }
    }
}
