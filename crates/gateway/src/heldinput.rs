//! A held tool call as a question an MCP client asks its user (CLAUDE.md invariant 191).
//!
//! MCP revision 2026-07-28 lets a server answer `tools/call` with "input required": the
//! client shows its user a page, and sends the same call again. That is what a held call
//! needs, so a client that can do it is told so in its own words. Everyone else gets the
//! refusal of invariant 179.
//!
//! What comes back is written by the client and decides nothing here. The policy plane is
//! asked about the repeat as about any call, and it alone knows whether a person approved.
//!
//! The shapes are those of the official schema, kept in `testdata/`.

use hmac::{Hmac, Mac};
use serde_json::{json, Map, Value};
use sha2::Sha256;

use crate::mcpsession::{hex, process_key, unhex, TAG_BYTES};

/// Sets the start of the address a held call is approved at.
pub const URL_BASE_VAR: &str = "TOKENFUSE_APPROVAL_URL_BASE";

/// The first revision of MCP with this answer. Every later one is taken to keep it: a
/// revision that drops or changes it needs an upper end in [`can_be_asked`].
const SINCE: &str = "2026-07-28";

/// Our one entry in `inputRequests`, and in the `inputResponses` that come back.
const KEY: &str = "io.taipanbox/approval";

/// Begins every `requestState` of ours: this, the approval id, a dot and a mark.
const STATE: &str = "tbx1.";

/// What the client shows beside the address. Fixed: nothing the agent, the tool or the
/// policy plane wrote is in it.
const MESSAGE: &str = "This tool call needs the approval of a person before it runs. \
                       Open the page to read the call and decide, then continue.";

/// Where an operator's people approve held calls.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalPages {
    base: String,
}

impl ApprovalPages {
    /// The operator's [`URL_BASE_VAR`]. Unset or blank is `None`, and every held call is
    /// then answered as before. Anything but a plain http or https address is refused, and
    /// the words of the refusal do not repeat it, because it may hold a credential.
    pub fn from(value: Option<&str>) -> Result<Option<ApprovalPages>, String> {
        let set = value.unwrap_or_default().trim();
        if set.is_empty() {
            return Ok(None);
        }
        let plain = reqwest::Url::parse(set).ok().filter(|u| {
            matches!(u.scheme(), "http" | "https")
                && u.host_str().is_some_and(|h| !h.is_empty())
                && u.username().is_empty()
                && u.password().is_none()
                && u.query().is_none()
                && u.fragment().is_none()
        });
        let Some(url) = plain else {
            return Err(format!(
                "{URL_BASE_VAR} is not an http or https address with a host and without user \
                 info, a query or a fragment, so no held call can point a person at it."
            ));
        };
        Ok(Some(ApprovalPages {
            base: url.as_str().trim_end_matches('/').to_string(),
        }))
    }

    /// Whether a person would open these pages with nothing protecting the way.
    pub fn in_the_clear(&self) -> bool {
        let local = ["http://127.0.0.1", "http://localhost", "http://[::1]"];
        self.base.starts_with("http://")
            && !local.iter().any(|l| {
                self.base
                    .strip_prefix(l)
                    .is_some_and(|rest| rest.is_empty() || rest.starts_with([':', '/']))
            })
    }

    /// The page of one approval, or `None` for an id that is not a plain word: it stands in
    /// an address a person is asked to open.
    fn page(&self, approval_id: &str) -> Option<String> {
        plain(approval_id).then(|| format!("{}/approvals/{approval_id}", self.base))
    }
}

/// Whether an approval id is a plain word, so it can stand in an address.
fn plain(approval_id: &str) -> bool {
    let word = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'-';
    (1..=64).contains(&approval_id.len()) && approval_id.bytes().all(word)
}

/// Whom a held call was held for: the agent the policy plane was asked about, and the
/// credential the door admitted the call by (empty when the door is open).
#[derive(Clone, Copy, Debug)]
pub struct HeldFor<'a> {
    pub agent: &'a str,
    pub principal: &'a str,
}

/// Made as a session id's mark is ([`crate::mcpsession`]) and with the same key, drawn once
/// per process. The first line keeps a mark of one kind from being one of the other.
fn mark(key: &[u8], whom: HeldFor<'_>, approval_id: &str) -> Hmac<Sha256> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("hmac takes any key length");
    mac.update(b"tokenfuse held approval v1");
    // Length-prefixed, so no two different holds serialize alike.
    for field in [whom.agent, whom.principal, approval_id] {
        mac.update(&(field.len() as u64).to_be_bytes());
        mac.update(field.as_bytes());
    }
    mac
}

fn state_of(key: &[u8], whom: HeldFor<'_>, approval_id: &str) -> String {
    let full = mark(key, whom, approval_id).finalize().into_bytes();
    format!("{STATE}{approval_id}.{}", hex(&full[..TAG_BYTES]))
}

fn approval_with<'s>(key: &[u8], whom: HeldFor<'_>, state: &'s str) -> Option<&'s str> {
    let (approval_id, tag) = state.strip_prefix(STATE)?.split_once('.')?;
    let tag = unhex(tag).filter(|t| t.len() == TAG_BYTES)?;
    // `verify_truncated_left` compares in constant time.
    mark(key, whom, approval_id)
        .verify_truncated_left(&tag)
        .ok()?;
    plain(approval_id).then_some(approval_id)
}

/// The approval in a `requestState` this process made for this very caller, or `None`.
pub fn approval_of<'s>(whom: HeldFor<'_>, state: &'s str) -> Option<&'s str> {
    approval_with(process_key(), whom, state)
}

/// What a request brought back from an earlier answer of ours.
#[derive(Debug, PartialEq, Eq)]
pub struct Brought {
    /// The user was asked and did not agree.
    pub refused: bool,
    /// Our state, when the user said "decline" in that word. The client wrote it, so it names
    /// an approval only where [`approval_of`] says that it does.
    pub declined: Option<String>,
    /// The user was asked and agreed to open the page. Not an approval.
    pub asked: bool,
    /// Something of the same kind that is not ours, so the upstream's.
    pub of_others: bool,
}

/// Take what is ours out of `req`, so that neither the policy plane nor the upstream sees
/// it, and say what was there. Everything else stays as it came.
pub fn take_ours(req: &mut Value) -> Brought {
    let mut brought = Brought {
        refused: false,
        declined: None,
        asked: false,
        of_others: false,
    };
    let Some(params) = req.get_mut("params").and_then(Value::as_object_mut) else {
        return brought;
    };
    let mut declined = false;
    if let Some(responses) = params
        .get_mut("inputResponses")
        .and_then(Value::as_object_mut)
    {
        if let Some(ours) = responses.remove(KEY) {
            // Only the one word that is a yes. A client that says anything else did not
            // bring one, and asking again would ask its user for ever.
            let action = ours.get("action").and_then(Value::as_str);
            brought.asked = action == Some("accept");
            brought.refused = !brought.asked;
            declined = action == Some("decline");
            if responses.is_empty() {
                params.remove("inputResponses");
            }
        }
    }
    if params.get("requestState").is_some_and(is_ours) {
        if let Some(Value::String(state)) = params.remove("requestState") {
            brought.declined = declined.then_some(state);
        }
    }
    brought.of_others =
        params.contains_key("inputResponses") || params.contains_key("requestState");
    brought
}

fn is_ours(state: &Value) -> bool {
    state.as_str().is_some_and(|s| s.starts_with(STATE))
}

/// Whether an upstream's answer uses a name that is the broker's. [`take_ours`] would keep
/// the client's reply to it from that upstream, and the user would take its question for
/// the broker's.
pub fn uses_ours(reply: &Value) -> bool {
    let Some(result) = reply.get("result") else {
        return false;
    };
    let requests = result.get("inputRequests").and_then(Value::as_object);
    requests.is_some_and(|r| r.contains_key(KEY)) || result.get("requestState").is_some_and(is_ours)
}

/// Whether the client that sent `req` speaks a revision with this answer and can show its
/// user an address. Both are said in every request of that revision.
fn can_be_asked(req: &Value) -> bool {
    let said = |name: &str| req.get("params")?.get("_meta")?.get(name);
    let version = said("io.modelcontextprotocol/protocolVersion").and_then(Value::as_str);
    let form = |v: &&str| {
        v.len() == SINCE.len()
            && v.bytes().zip(SINCE.bytes()).all(|(b, like)| match like {
                b'-' => b == b'-',
                _ => b.is_ascii_digit(),
            })
    };
    // Dates of one form are in the order of their text.
    let new_enough = version.filter(form).is_some_and(|v| v >= SINCE);
    let shows_urls = said("io.modelcontextprotocol/clientCapabilities")
        .and_then(|c| c.get("elicitation")?.get("url"))
        .is_some_and(Value::is_object);
    new_enough && shows_urls
}

/// The answer to a held call as a question for the client's user, or `None` when the client,
/// the operator or the approval does not allow one. The caller has made sure that a repeat
/// of the call is what opens it.
pub fn ask_the_user(
    pages: Option<&ApprovalPages>,
    req: &Value,
    id: &Value,
    approval_id: &str,
    whom: HeldFor<'_>,
) -> Option<Value> {
    if !can_be_asked(req) {
        return None;
    }
    let url = pages?.page(approval_id)?;
    let mut requests = Map::new();
    requests.insert(
        KEY.to_string(),
        json!({
            "method": "elicitation/create",
            "params": { "mode": "url", "message": MESSAGE, "url": url },
        }),
    );
    Some(json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": {
            "resultType": "input_required",
            "inputRequests": requests,
            "requestState": state_of(process_key(), whom, approval_id),
        },
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCHEMA: &str = include_str!("../testdata/mcp-2026-07-28-input-required.ts");

    /// The members of one interface of the schema: its name and whether it must be there.
    fn members(interface: &str) -> Vec<(String, bool)> {
        let from = format!("export interface {interface} ");
        let body = SCHEMA.split(&from).nth(1).expect(interface);
        let body = body.split("\n}").next().unwrap();
        let members: Vec<_> = body
            .lines()
            .filter_map(|l| l.strip_prefix("  ")?.split_once(": "))
            .map(|(name, _)| (name.trim_end_matches('?'), !name.ends_with('?')))
            .filter(|(name, _)| name.bytes().all(|b| b.is_ascii_alphabetic() || b == b'_'))
            .map(|(name, must)| (name.to_string(), must))
            .collect();
        assert!(!members.is_empty(), "{interface}");
        members
    }

    /// `value` has every member the interfaces require, and none they do not name.
    fn is_a(value: &Value, interfaces: &[&str]) {
        let known: Vec<_> = interfaces.iter().flat_map(|i| members(i)).collect();
        let value = value.as_object().unwrap();
        for (name, must) in &known {
            assert!(!must || value.contains_key(name), "{interfaces:?}: {name}");
        }
        for name in value.keys() {
            assert!(
                known.iter().any(|(k, _)| k == name),
                "{interfaces:?}: {name}"
            );
        }
    }

    const WHOM: HeldFor<'_> = HeldFor {
        agent: "agent://acme.example/a",
        principal: "key:first",
    };

    fn pages() -> ApprovalPages {
        ApprovalPages::from(Some("https://console.example/tbx/"))
            .unwrap()
            .unwrap()
    }

    fn call(version: Value, capabilities: Value) -> Value {
        json!({
            "jsonrpc": "2.0", "id": 11, "method": "tools/call",
            "params": {
                "name": "deploy",
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": version,
                    "io.modelcontextprotocol/clientCapabilities": capabilities,
                },
            },
        })
    }

    fn able() -> Value {
        json!({ "elicitation": { "url": {} } })
    }

    #[test]
    fn the_question_has_the_shape_of_the_official_schema() {
        let req = call(json!("2026-07-28"), able());
        let answer = ask_the_user(Some(&pages()), &req, &json!(11), "ap_7f", WHOM).unwrap();
        assert_eq!(answer["id"], 11);
        let result = &answer["result"];
        is_a(result, &["Result", "InputRequiredResult"]);
        assert_eq!(result["resultType"], "input_required");
        let state = result["requestState"].as_str().unwrap();
        assert_eq!(approval_of(WHOM, state), Some("ap_7f"));
        assert_eq!(state.len(), "tbx1.ap_7f.".len() + 2 * TAG_BYTES);
        let requests = result["inputRequests"].as_object().unwrap();
        assert_eq!(requests.len(), 1);
        let question = &requests[KEY];
        is_a(question, &["ElicitRequest"]);
        assert_eq!(question["method"], "elicitation/create");
        is_a(&question["params"], &["ElicitRequestURLParams"]);
        assert_eq!(question["params"]["mode"], "url");
        assert_eq!(question["params"]["message"], MESSAGE);
        assert_eq!(
            question["params"]["url"],
            "https://console.example/tbx/approvals/ap_7f"
        );
        // And what comes back has the names this module reads.
        let back: Vec<_> = members("InputResponseRequestParams")
            .into_iter()
            .map(|(name, _)| name)
            .collect();
        assert_eq!(back, ["inputResponses", "requestState"]);
        assert_eq!(members("ElicitResult")[0], ("action".to_string(), true));
        assert!(SCHEMA.contains("action: \"accept\" | \"decline\" | \"cancel\";"));
    }

    #[test]
    fn a_client_that_did_not_say_it_can_be_asked_is_not() {
        let asked = |version: Value, capabilities: Value| {
            let req = call(version, capabilities);
            ask_the_user(Some(&pages()), &req, &json!(1), "ap_7f", WHOM).is_some()
        };
        for version in ["2026-07-28", "2026-07-29", "2026-10-01", "2027-01-01"] {
            assert!(asked(json!(version), able()), "{version}");
        }
        for version in [
            json!("2026-07-27"),
            json!("2025-11-25"),
            json!("2026-7-28"),
            json!("2026-07-28 "),
            json!("DRAFT-2027"),
            json!("9"),
            json!("\u{662}026-07-2"),
            json!(20260728),
            json!(null),
            json!(["2026-07-28"]),
        ] {
            assert!(!asked(version.clone(), able()), "{version}");
        }
        for capabilities in [
            json!({}),
            json!({ "elicitation": {} }),
            json!({ "elicitation": { "form": {} } }),
            json!({ "elicitation": { "url": null } }),
            json!({ "elicitation": { "url": true } }),
            json!({ "elicitation": "url" }),
            json!({ "url": {} }),
            json!([{ "elicitation": { "url": {} } }]),
            json!(null),
        ] {
            assert!(
                !asked(json!("2026-07-28"), capabilities.clone()),
                "{capabilities}"
            );
        }
        let req = call(json!("2026-07-28"), able());
        assert!(ask_the_user(None, &req, &json!(1), "ap_7f", WHOM).is_none());
    }

    #[test]
    fn an_approval_id_that_is_not_a_plain_word_makes_no_address() {
        let long = "a".repeat(64);
        for id in ["a", "ap_0f3c", "AP-9", long.as_str()] {
            let page = pages().page(id).unwrap();
            assert_eq!(page, format!("https://console.example/tbx/approvals/{id}"));
        }
        let longer = "a".repeat(65);
        for id in [
            "",
            ".",
            "..",
            "../x",
            "a/b",
            "a?b",
            "a#b",
            "a%2f",
            "a b",
            "a\n",
            "a\u{200b}",
            "\u{430}p",
            longer.as_str(),
        ] {
            assert_eq!(pages().page(id), None, "{id:?}");
        }
    }

    #[test]
    fn an_address_base_is_a_plain_web_address_or_the_start_is_refused() {
        assert_eq!(ApprovalPages::from(None), Ok(None));
        assert_eq!(ApprovalPages::from(Some("  ")), Ok(None));
        for (set, base) in [
            (" https://c.example ", "https://c.example"),
            ("https://c.example/a/b//", "https://c.example/a/b"),
            ("http://10.0.0.7:8443/", "http://10.0.0.7:8443"),
        ] {
            let pages = ApprovalPages::from(Some(set)).unwrap().unwrap();
            assert_eq!(pages.base, base);
        }
        for bad in [
            "console.example",
            "javascript:alert(1)",
            "file:///etc/MARK",
            "ftp://c.example",
            "https://",
            "https://u:MARK@c.example",
            "https://MARK@c.example",
            "https://c.example/?key=MARK",
            "https://c.example/#MARK",
        ] {
            let refused = ApprovalPages::from(Some(bad)).unwrap_err();
            assert!(refused.starts_with(URL_BASE_VAR), "{refused}");
            assert!(!refused.contains("MARK"), "{refused}");
        }
        let clear = |set: &str| {
            ApprovalPages::from(Some(set))
                .unwrap()
                .unwrap()
                .in_the_clear()
        };
        assert!(clear("http://c.example") && clear("http://localhost.evil.example"));
        assert!(!clear("https://c.example") && !clear("http://localhost:3000/x"));
        assert!(!clear("http://127.0.0.1") && !clear("http://[::1]:8080"));
    }

    #[test]
    fn only_ours_is_taken_out_and_only_accept_is_a_yes() {
        let taken = |mut params: Value| {
            let mut req = json!({ "method": "tools/call", "params": params.take() });
            let brought = take_ours(&mut req);
            assert!(!(brought.asked && brought.refused));
            (req["params"].take(), brought.refused, brought.of_others)
        };
        let theirs = json!({ "action": "accept", "content": { "a": 1 } });
        assert_eq!(
            taken(json!({
                "name": "deploy", "requestState": "tbx1.ap_7f",
                "inputResponses": { KEY: { "action": "accept" } },
            })),
            (json!({ "name": "deploy" }), false, false)
        );
        assert_eq!(
            taken(json!({
                "requestState": "theirs",
                "inputResponses": { KEY: { "action": "accept" }, "who": theirs.clone() },
            })),
            (
                json!({ "requestState": "theirs", "inputResponses": { "who": theirs } }),
                false,
                true
            )
        );
        for answer in [
            json!({ "action": "decline" }),
            json!({ "action": "cancel" }),
            json!({ "action": "Accept" }),
            json!({ "action": ["accept"] }),
            json!({}),
            json!("accept"),
            json!(null),
        ] {
            let (left, refused, _) = taken(json!({ "inputResponses": { KEY: answer.clone() } }));
            assert!(refused, "{answer}");
            assert_eq!(left, json!({}));
        }
        // Nothing of ours, so nothing changes: an empty map is the client's own.
        for as_it_was in [
            json!({ "inputResponses": {} }),
            json!({ "inputResponses": [KEY], "requestState": 7 }),
            json!({ "requestState": " tbx1.ap_7f" }),
        ] {
            assert_eq!(taken(as_it_was.clone()), (as_it_was, false, true));
        }
        assert_eq!(taken(json!([1])), (json!([1]), false, false));
        let asked = |responses: Value| {
            take_ours(&mut json!({ "params": { "inputResponses": responses } })).asked
        };
        assert!(asked(json!({ KEY: { "action": "accept" } })));
        assert!(!asked(json!({ KEY: { "action": "cancel" } })));
        assert!(!asked(json!({ "who": { "action": "accept" } })));
    }

    #[test]
    fn only_a_decline_brings_our_state_back() {
        let declined = |answer: Value, state: Value| {
            take_ours(&mut json!({ "params": {
                "inputResponses": { KEY: answer }, "requestState": state,
            } }))
            .declined
        };
        let no = || json!({ "action": "decline" });
        assert_eq!(declined(no(), json!("tbx1.a.b")), Some("tbx1.a.b".into()));
        // A dismissed page is not a no, and neither is a word this build does not know.
        for answer in ["cancel", "accept", "Decline", ""] {
            let answer = json!({ "action": answer });
            assert_eq!(declined(answer, json!("tbx1.a.b")), None);
        }
        for state in [json!("ap_7f"), json!(["tbx1.a.b"]), json!(null)] {
            assert_eq!(declined(no(), state.clone()), None, "{state}");
        }
        let mut alone = json!({ "params": { "requestState": "tbx1.a.b" } });
        assert_eq!(take_ours(&mut alone).declined, None);
    }

    #[test]
    fn a_state_names_its_approval_to_the_caller_it_was_made_for_and_to_no_other() {
        const KEY: &[u8] = b"a fixed key for the tests, 32 b!";
        let state = state_of(KEY, WHOM, "ap_7f");
        assert_eq!(approval_with(KEY, WHOM, &state), Some("ap_7f"));

        let whom = |agent, principal| HeldFor { agent, principal };
        for other in [
            whom("agent://acme.example/b", WHOM.principal),
            whom(WHOM.agent, "key:second"),
            whom(WHOM.agent, ""),
            whom("", WHOM.principal),
            // Fields cannot slide into each other.
            whom("agent://acme.example/akey:", "first"),
        ] {
            assert_eq!(approval_with(KEY, other, &state), None, "{other:?}");
        }
        // The process that made it is gone.
        assert_eq!(
            approval_with(b"another key entirely, 32 bytes!!", WHOM, &state),
            None
        );
        let tag = state.rsplit_once('.').unwrap().1;
        let session = crate::mcpsession::Binding {
            upstream: WHOM.agent,
            principal: WHOM.principal,
        };
        let of_a_session = crate::mcpsession::wrap_with(KEY, session, "ap_7f").unwrap();
        for forged in [
            "tbx1.ap_7f".to_string(),
            "tbx1.ap_7f.".to_string(),
            "tbx1.".to_string(),
            format!("tbx1.ap_8f.{tag}"),
            format!("tbx1.ap_7f.{}", &tag[..tag.len() - 2]),
            format!("tbx1.ap_7f.{tag}00"),
            format!("tbx1.ap_7f.{}", "0".repeat(tag.len())),
            format!("tbx1.ap_7f.x.{tag}"),
            format!("tbx1.{tag}"),
            format!("tbx1.ap_7f.{}", of_a_session.split('.').nth(1).unwrap()),
        ] {
            assert_eq!(approval_with(KEY, WHOM, &forged), None, "{forged}");
        }
        // Ours, and still no address: a mark is never put on such an id, and none is read.
        for id in ["", "a/b", "../x", "a?b", "a%2f"] {
            let state = state_of(KEY, WHOM, id);
            assert_eq!(approval_with(KEY, WHOM, &state), None, "{id}");
        }
    }

    #[test]
    fn an_answer_that_uses_a_name_of_ours_is_known() {
        for ours in [
            json!({ "result": { "inputRequests": { "who": {}, KEY: null } } }),
            json!({ "result": { "requestState": "tbx1." } }),
        ] {
            assert!(uses_ours(&ours), "{ours}");
        }
        for not in [
            json!({ "result": { "inputRequests": { "who": {} }, "requestState": "tbx1" } }),
            json!({ "result": { "inputRequests": [KEY], "requestState": ["tbx1.a"] } }),
            json!({ "result": { "content": [{ "text": "tbx1.a io.taipanbox/approval" }] } }),
            json!({ "inputRequests": { KEY: {} } }),
            json!({ "error": { "code": -1 } }),
            json!("tbx1."),
        ] {
            assert!(!uses_ours(&not), "{not}");
        }
    }
}
