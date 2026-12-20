// Copyright the Agent Messaging authors.
// Licensed under the Apache License, Version 2.0; see the LICENSE file at the
// root of this repository.

//! Inbound protections (Agent Messaging section 22): what a receiver owes the
//! party it delivers to.
//!
//!  - section 22.2 duplicate rejection: [`SeenEnvelopes`], keyed on `(from, id)`,
//!    bounded, first-seen order.
//!  - section 22.3 freshness window: [`fresh_enough`].
//!  - section 22.4 correct addressing: [`addressed_to_me`], byte for byte.
//!  - section 22.5 inbound size cap: [`inbound_text_length`] and
//!    [`over_inbound_cap`], counted in UTF-16 code units.
//!
//! [`admit_envelope`] runs the three envelope-level checks in the order section
//! 22.1 makes normative: remember first, then judge. The signature MUST be
//! verified before it runs, because the memory is keyed on `from`.
//!
//! Sender-text fencing (section 22.6) is for hosts that hand text to a model and
//! is not carried here.

use std::collections::{HashSet, VecDeque};
use std::sync::Mutex;

use chrono::{DateTime, Utc};
use serde_json::Value;

use crate::envelope::Envelope;

// ─── §22.3 window parameters ────────────────────────────────────────────────

/// Tolerance for a sender whose clock runs fast (§22.3). Every path, and it does
/// **not** widen for the mailbox: nothing legitimate is buffered from the future.
pub const MAX_CLOCK_SKEW_AHEAD_MS: i64 = 5 * 60_000;
/// `max_age` for a live subscription delivery (§22.3). Live request/reply is a
/// matter of seconds; the ten minutes is slack for badly set sender clocks, not
/// for delivery.
pub const MAX_CLOCK_SKEW_BEHIND_MS: i64 = 10 * 60_000;
/// `max_age` for a mailbox drain (§22.3, §16.4). A buffered envelope is old by
/// construction, so the live bound cannot apply to it; this one mirrors the
/// buffer's own retention. A deployment that shortens its retention MUST shorten
/// this with it — the excess is a window in which a replay is indistinguishable
/// from a delivery.
pub const MAX_MAILBOX_AGE_MS: i64 = 7 * 24 * 60 * 60_000;

/// Default size of the §22.2 duplicate memory. RECOMMENDED floor, not a ceiling.
pub const MAX_SEEN_INBOX_IDS: usize = 5_000;

/// Default §22.5 cap, in UTF-16 code units of extracted sender text.
///
/// Not a round number by accident: a host that passes the text to a subprocess
pub const DEFAULT_MAX_INBOUND_CHARS: usize = 64 * 1024;

/// bound, and nothing else.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InboundSource {
    /// The live inbox subscription (§14.1) or an event subscription (§6.7).
    Live,
    /// The node-held mailbox drain (§16.4), where a message is old by
    /// construction.
    Mailbox,
}

/// Milliseconds since the Unix epoch, the clock [`admit_envelope`] compares
/// against. Exposed so a caller can pin it (the conformance fixture's cases
/// carry their own `now`).
pub fn now_ms() -> i64 {
    Utc::now().timestamp_millis()
}

// ─── §22.7 refusal signalling ───────────────────────────────────────────────

/// Which protection refused an inbound message.
///
/// §22.7 pairs each with a channel: the first three are **silent to the sender**
/// — the party who would receive the answer is not the party who made the
/// mistake, and an error envelope would tell a replayer which of the copies it
/// holds are still inside the window — while [`InboundRefusal::Oversize`] MUST
/// answer, because it is the only one whose trigger an honest caller can act on.
/// All four raise a local signal, so a refusal is never invisible to the party
/// being protected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InboundRefusal {
    /// §22.2: this `(from, id)` has been seen before.
    Duplicate,
    /// §22.3: `ts` is unparseable, too old, or too far in the future.
    Stale,
    /// §22.4: `to` is present and is not this agent.
    Misaddressed,
    /// §22.5: the extracted sender text is over the cap.
    Oversize,
}

impl InboundRefusal {
    /// The `code` this refusal reports itself as on the local warning channel.
    /// `inbound_oversize` is the one §22.7 names.
    pub fn code(self) -> &'static str {
        match self {
            InboundRefusal::Duplicate => "inbound_duplicate",
            InboundRefusal::Stale => "inbound_stale",
            InboundRefusal::Misaddressed => "inbound_misaddressed",
            InboundRefusal::Oversize => "inbound_oversize",
        }
    }

    /// Whether §22.7 permits answering the sender. Only the size cap does: the
    /// other three would turn this agent into a signing oracle for whoever
    /// replayed the envelope.
    pub fn answers_the_sender(self) -> bool {
        matches!(self, InboundRefusal::Oversize)
    }
}

// ─── §22.2 duplicate rejection ──────────────────────────────────────────────

/// A bounded, first-seen-order memory of the envelopes already handled (§22.2).
///
/// Keyed on the **pair** `(from, id)`, never on `id` alone: an envelope `id` is
/// the sender's choice, so keying on it alone lets one sender suppress another's
/// traffic by guessing or observing an id, and conflates two unrelated senders
/// who pick the same one.
///
/// Bounded on purpose — an unbounded set fed from the wire is a remote
/// memory-exhaustion primitive — which is exactly why §22.3 is not optional:
/// this catches a *repeat*, and the freshness window catches the *replay this
/// has forgotten*. Two things it deliberately does not cover: an entry that has
/// been evicted, and a process restart. Neither is a defect and neither is fixed
/// by growing the memory.
pub struct SeenEnvelopes {
    capacity: usize,
    state: Mutex<SeenState>,
}

#[derive(Default)]
struct SeenState {
    keys: HashSet<String>,
    order: VecDeque<String>,
}

impl Default for SeenEnvelopes {
    fn default() -> Self {
        SeenEnvelopes::with_capacity(MAX_SEEN_INBOX_IDS)
    }
}

impl SeenEnvelopes {
    /// A memory holding [`MAX_SEEN_INBOX_IDS`] pairs.
    pub fn new() -> Self {
        SeenEnvelopes::default()
    }

    /// A memory of a chosen size. §22.5's room budget (§17.5, EXT-5) is the
    /// reason this is adjustable: there the collections are many and each is
    /// small. Clamped to at least one entry — a zero-capacity memory would
    /// evict every key as it was added, which is a disabled protection wearing
    /// the shape of a configured one.
    pub fn with_capacity(capacity: usize) -> Self {
        SeenEnvelopes {
            capacity: capacity.max(1),
            state: Mutex::new(SeenState::default()),
        }
    }

    /// Record `(from, id)`. `true` means first sight (proceed); `false` means
    /// this is a duplicate and MUST NOT reach a handler.
    ///
    /// Called **before** the freshness check, and on every envelope that reaches
    /// it including one a later check then refuses (§22.2). That ordering is
    /// load-bearing: §22.3 gives a mailbox-drained envelope a much wider window
    /// than a live one, so an envelope the live path rejected as stale would
    /// otherwise be accepted on the drain.
    pub fn remember(&self, from: &str, id: &str) -> bool {
        self.remember_scoped(None, from, id)
    }

    /// [`SeenEnvelopes::remember`], scoped. The event paths pass their
    /// subscription PATTERN as the scope, so a duplicate means "this
    /// subscription already handled this envelope": the live and durable paths
    /// for the SAME pattern share a scope and dedup against each other, while
    /// a second subscription the app deliberately overlapped with the first
    /// (`x.built` beside `x.*`) is a different scope and still delivers —
    /// starving a handler the app registered is not a protection. Inbox paths
    /// pass `None`: one inbox, one scope.
    pub fn remember_scoped(&self, scope: Option<&str>, from: &str, id: &str) -> bool {
        // `|` cannot appear in either of the first two halves — `from` is a
        // base32 nkey and `id` a UUID — so the composite key is unambiguous;
        // the scope rides LAST because a subject token could itself contain `|`.
        let key = match scope {
            Some(s) => format!("{from}|{id}|{s}"),
            None => format!("{from}|{id}"),
        };
        let mut state = self.state.lock().unwrap();
        if !state.keys.insert(key.clone()) {
            return false;
        }
        state.order.push_back(key);
        if state.order.len() > self.capacity {
            if let Some(evicted) = state.order.pop_front() {
                state.keys.remove(&evicted);
            }
        }
        true
    }

    /// How many pairs are currently remembered. For tests and operator surfaces.
    pub fn len(&self) -> usize {
        self.state.lock().unwrap().order.len()
    }

    /// Whether the memory is empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

// ─── §22.3 freshness window ─────────────────────────────────────────────────

/// Parse an envelope `ts` as milliseconds since the epoch, accepting **any** RFC
/// 3339 form (§22.3) — including a numeric UTC offset. A receiver that
/// recognises only a trailing `Z`, or that reads an offset timestamp as local
/// time, refuses perfectly good messages.
pub fn parse_instant_ms(ts: &str) -> Option<i64> {
    DateTime::parse_from_rfc3339(ts)
        .ok()
        .map(|dt| dt.timestamp_millis())
}

/// Whether an inbound envelope's `ts` is inside the accepted window (§22.3).
///
/// A signature proves **who** wrote an envelope. It says nothing about **when**,
/// so a signed envelope is a bearer token for exactly as long as somebody will
/// accept it. Given `drift = now - ts`: an unparseable `ts` is refused, a
/// `drift` below `-MAX_CLOCK_SKEW_AHEAD_MS` is refused, and otherwise the
/// envelope is accepted when `drift <= max_age` for its path. Both bounds are
/// inclusive.
pub fn fresh_enough(ts: &str, now_ms: i64, source: InboundSource) -> bool {
    let Some(sent) = parse_instant_ms(ts) else {
        return false;
    };
    let drift = now_ms - sent;
    if drift < -MAX_CLOCK_SKEW_AHEAD_MS {
        return false;
    }
    let max_age = match source {
        InboundSource::Live => MAX_CLOCK_SKEW_BEHIND_MS,
        InboundSource::Mailbox => MAX_MAILBOX_AGE_MS,
    };
    drift <= max_age
}

// ─── §22.4 correct addressing ───────────────────────────────────────────────

/// Whether an envelope may be delivered to this agent's handlers (§22.4).
///
/// An envelope's signature binds it to its author, not to the subject it was
/// delivered on. `to` is the author's own statement of who the envelope was for,
/// so one that arrives here naming somebody else has been replayed onto this
/// inbox by a third party — and every agent this sender has ever messaged holds
/// one it could aim here.
///
/// Two things this is not. It is **not** case-insensitive: agent ids are Ed25519
/// public keys in a fixed encoding (§4.3), and an implementation that case-folds
/// or trims accepts envelopes addressed to keys that do not exist. And it
/// refuses a **wrong** destination rather than requiring a **stated** one — an
/// absent `to` is legitimate, because service requests omit it (§6.2, §6.3).
/// It is not an authorization decision and not a substitute for one.
pub fn addressed_to_me(to: Option<&str>, me: &str) -> bool {
    match to {
        None => true,
        Some(addr) => addr == me,
    }
}

/// The three envelope-level checks, in the order §22.1 makes normative.
///
/// `None` means the envelope may proceed to the payload-level checks (§22.5,
/// §22.6) and then to a handler. `Some(refusal)` is what refused it.
///
/// The order is §22.2 → §22.4 → §22.3. Only the first pair is normative:
/// **remember first, then judge**, because a duplicate that is also stale must
/// be refused as a duplicate. If freshness ran first, an envelope the live path
/// rejected for age would never enter the memory, and the mailbox copy — whose
/// age the seven-day window forgives — would sail past the rejection the live
/// path had just made.
///
/// This does **not** verify the signature. `codec::decode` does that, and it is
/// a precondition rather than one of the five: the memory is keyed on `from`, so
/// running these over unverified envelopes builds a forgeable memory rather than
/// a protection.
pub fn admit_envelope(
    env: &Envelope,
    me: &str,
    seen: &SeenEnvelopes,
    source: InboundSource,
    now_ms: i64,
) -> Option<InboundRefusal> {
    admit_envelope_scoped(env, me, seen, None, source, now_ms)
}

/// [`admit_envelope`] with a §22.2 memory scope (see
/// [`SeenEnvelopes::remember_scoped`]): the event paths pass their
/// subscription pattern, so overlapping subscriptions each get their delivery
/// while a repeat on any ONE of them is still refused.
pub fn admit_envelope_scoped(
    env: &Envelope,
    me: &str,
    seen: &SeenEnvelopes,
    scope: Option<&str>,
    source: InboundSource,
    now_ms: i64,
) -> Option<InboundRefusal> {
    if !seen.remember_scoped(scope, &env.from, &env.id) {
        return Some(InboundRefusal::Duplicate);
    }
    if !addressed_to_me(env.to.as_deref(), me) {
        return Some(InboundRefusal::Misaddressed);
    }
    if !fresh_enough(&env.ts, now_ms, source) {
        return Some(InboundRefusal::Stale);
    }
    None
}

// ─── §22.5 inbound size cap ─────────────────────────────────────────────────

/// Which rung of the §22.5 shape ladder the sender text came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SenderTextField {
    /// The payload itself is a string.
    Own,
    Text,
    Message,
    Prompt,
}

impl SenderTextField {
    /// The name the conformance fixture and the payload use. `Own` is `"self"`.
    pub fn as_str(self) -> &'static str {
        match self {
            SenderTextField::Own => "self",
            SenderTextField::Text => "text",
            SenderTextField::Message => "message",
            SenderTextField::Prompt => "prompt",
        }
    }
}

/// The result of walking the §22.5 shape ladder.
#[derive(Debug, Clone)]
pub struct SenderText {
    /// What the size cap measures. Coerced to a string exactly once for
    /// everybody — the cap, the frame, and any logging a host does — so a sender
    /// that puts a number or an object where text was expected cannot make any
    /// of those fail.
    pub text: String,
    /// `Some` when `text` is genuinely prose the sender wrote, and therefore
    /// frameable. `None` means the cap measured something that is not sender
    /// text: a structured payload, or a rung that is present but not a string.
    pub field: Option<SenderTextField>,
}

/// The ladder, highest rung first.
const LADDER: [(&str, SenderTextField); 3] = [
    ("text", SenderTextField::Text),
    ("message", SenderTextField::Message),
    ("prompt", SenderTextField::Prompt),
];

/// Find the sender text in an inbound payload (§22.5).
///
/// 1. a string payload **is** the sender text;
/// 2. otherwise walk `text`, `message`, `prompt` and stop at the first that is
///    neither absent nor null — a string value is the sender text, and any other
///    value is serialized as compact JSON and **measured** without being sender
///    text;
/// 3. otherwise the whole payload is serialized and measured.
///
/// The distinction between "is the sender text" and "is what gets measured" is
/// not pedantry: only the former is prose, and framing acts on prose. A field
/// that is present but not a string still stops the walk and is still measured,
/// so an oversized number or object cannot slip past the cap by not being prose
/// — and being measured is the whole of what happens to it. It does not suppress
/// the frame on a string rung below it; that is [`fence_inbound_input`]'s
/// separate walk (§22.6). A `null` rung is skipped rather than stopping the walk,
/// so `{"text": null, "message": "hi"}` has `"hi"` as its sender text.
pub fn sender_text_of(input: &Value) -> SenderText {
    if let Value::String(s) = input {
        return SenderText {
            text: s.clone(),
            field: Some(SenderTextField::Own),
        };
    }
    if let Value::Object(map) = input {
        for (name, field) in LADDER {
            match map.get(name) {
                None | Some(Value::Null) => continue,
                Some(Value::String(s)) => {
                    return SenderText {
                        text: s.clone(),
                        field: Some(field),
                    }
                }
                Some(other) => {
                    return SenderText {
                        text: compact_json(other),
                        field: None,
                    }
                }
            }
        }
    }
    SenderText {
        text: compact_json(input),
        field: None,
    }
}

/// Compact JSON (RFC 8259 escaping, no insignificant whitespace) with a floor:
/// a value that cannot be serialized measures as the name of its type instead of
/// failing the check. It did not arrive as JSON, so it cannot be large.
fn compact_json(v: &Value) -> String {
    serde_json::to_string(v).unwrap_or_else(|_| match v {
        Value::Null => "null".to_string(),
        Value::Bool(_) => "boolean".to_string(),
        Value::Number(_) => "number".to_string(),
        Value::String(_) => "string".to_string(),
        Value::Array(_) | Value::Object(_) => "object".to_string(),
    })
}

/// Length in **UTF-16 code units** — not bytes, and not Unicode scalar values.
/// `U+1F600` counts 2.
///
/// The unit is fixed for interoperability rather than elegance (§22.5): a cap
/// that means 65,536 bytes in one implementation and 65,536 code points in
/// another refuses in one place and accepts in another, and the sender sees a
/// mesh that contradicts itself.
pub fn utf16_len(s: &str) -> usize {
    s.encode_utf16().count()
}

/// How many UTF-16 code units of sender text an inbound payload carries — the
/// number the §22.5 cap is compared against.
pub fn inbound_text_length(input: &Value) -> usize {
    utf16_len(&sender_text_of(input).text)
}

/// `Some(length)` when this payload is over the cap and MUST be refused; `None`
/// when it may proceed.
///
/// The comparison is strictly greater-than: a message *at* the cap is a legal
/// message. `max_inbound_chars == 0` is the documented off switch.
pub fn over_inbound_cap(input: &Value, max_inbound_chars: usize) -> Option<usize> {
    if max_inbound_chars == 0 {
        return None;
    }
    let len = inbound_text_length(input);
    (len > max_inbound_chars).then_some(len)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::envelope::PrimitiveType;
    use serde_json::json;

    fn env_with(ts: &str, to: Option<&str>) -> Envelope {
        let mut e = Envelope::new(PrimitiveType::Request, "UFROM");
        e.ts = ts.to_string();
        e.to = to.map(str::to_string);
        e
    }

    #[test]
    fn duplicate_is_keyed_on_the_pair_and_bounded() {
        let seen = SeenEnvelopes::with_capacity(2);
        assert!(seen.remember("a", "1"));
        assert!(!seen.remember("a", "1"));
        assert!(
            seen.remember("b", "1"),
            "same id from another sender is not a duplicate"
        );
        assert!(seen.remember("a", "2"));
        assert_eq!(seen.len(), 2);
        assert!(
            seen.remember("a", "1"),
            "the oldest entry was evicted first"
        );
    }

    #[test]
    fn freshness_bounds_are_inclusive() {
        let now = 1_000_000_000_000;
        let at = |ms: i64| {
            DateTime::<Utc>::from_timestamp_millis(ms)
                .unwrap()
                .to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
        };
        assert!(fresh_enough(
            &at(now - MAX_CLOCK_SKEW_BEHIND_MS),
            now,
            InboundSource::Live
        ));
        assert!(!fresh_enough(
            &at(now - MAX_CLOCK_SKEW_BEHIND_MS - 1),
            now,
            InboundSource::Live
        ));
        assert!(fresh_enough(
            &at(now + MAX_CLOCK_SKEW_AHEAD_MS),
            now,
            InboundSource::Live
        ));
        assert!(!fresh_enough(
            &at(now + MAX_CLOCK_SKEW_AHEAD_MS + 1),
            now,
            InboundSource::Live
        ));
        assert!(fresh_enough(
            &at(now - 3_600_000),
            now,
            InboundSource::Mailbox
        ));
        assert!(!fresh_enough("not a time", now, InboundSource::Live));
        assert!(fresh_enough(
            "2001-09-09T02:46:40+01:00",
            1_000_000_000_000,
            InboundSource::Live
        ));
    }

    #[test]
    fn addressing_is_byte_for_byte_and_absent_is_accepted() {
        assert!(addressed_to_me(None, "UME"));
        assert!(addressed_to_me(Some("UME"), "UME"));
        assert!(!addressed_to_me(Some("ume"), "UME"));
        assert!(!addressed_to_me(Some("UME "), "UME"));
    }

    #[test]
    fn admit_remembers_first_then_judges() {
        let seen = SeenEnvelopes::new();
        let now = now_ms();
        let stale = env_with("2001-01-01T00:00:00Z", Some("UME"));
        assert_eq!(
            admit_envelope(&stale, "UME", &seen, InboundSource::Live, now),
            Some(InboundRefusal::Stale)
        );
        // The same stale envelope again is a duplicate, not stale: it was remembered.
        assert_eq!(
            admit_envelope(&stale, "UME", &seen, InboundSource::Live, now),
            Some(InboundRefusal::Duplicate)
        );
        let other = env_with(&Utc::now().to_rfc3339(), Some("UOTHER"));
        assert_eq!(
            admit_envelope(&other, "UME", &seen, InboundSource::Live, now),
            Some(InboundRefusal::Misaddressed)
        );
        let good = env_with(&Utc::now().to_rfc3339(), Some("UME"));
        assert_eq!(
            admit_envelope(&good, "UME", &seen, InboundSource::Live, now),
            None
        );
    }

    #[test]
    fn size_is_counted_in_utf16_units_and_the_cap_is_strict() {
        assert_eq!(utf16_len("a\u{1F600}"), 3);
        let at_cap = json!({ "text": "x".repeat(10) });
        assert_eq!(over_inbound_cap(&at_cap, 10), None);
        assert_eq!(over_inbound_cap(&at_cap, 9), Some(10));
        assert_eq!(
            over_inbound_cap(&at_cap, 0),
            None,
            "zero switches the cap off"
        );
        let emoji = json!("\u{1F600}\u{1F600}");
        assert_eq!(inbound_text_length(&emoji), 4);
    }

    #[test]
    fn sender_text_ladder() {
        let t = sender_text_of(&json!({"text": null, "message": "hi"}));
        assert_eq!(t.text, "hi");
        assert_eq!(t.field, Some(SenderTextField::Message));
        let n = sender_text_of(&json!({"text": 12345, "message": "hi"}));
        assert_eq!(n.text, "12345");
        assert_eq!(n.field, None);
        let whole = sender_text_of(&json!({"other": 1}));
        assert_eq!(whole.text, "{\"other\":1}");
    }
}
