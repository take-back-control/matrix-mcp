//! How a room notifies the user: which push rules stand for a mode, and what
//! has to change for another one.
//!
//! The rules are the same as other Matrix clients write, so a room muted here
//! is muted there. `matrix-sdk` has this too, but it plans a change with the
//! rules of the last sync: right after a change elsewhere it would leave an old
//! rule in place.

use matrix_sdk::ruma::push::{
    Action, ConditionalPushRule, EventMatchConditionData, NewConditionalPushRule, NewPushRule,
    NewSimplePushRule, PushCondition, RuleKind, Ruleset, SoundTweakValue, Tweak,
};
use matrix_sdk::ruma::{OwnedRoomId, RoomId};
use rmcp::schemars;
use serde::{Deserialize, Serialize};

/// What a room notifies about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RoomNotifications {
    /// Every message.
    All,
    /// Only messages that mention the user, and keywords.
    Mentions,
    /// Nothing.
    Mute,
    /// The room has no setting of its own; the account's general one applies.
    Default,
}

/// One change of the user's push rules.
#[derive(Debug, Clone)]
pub enum Step {
    Delete(RuleKind, String),
    Set(NewPushRule),
}

/// Whether `rule` is about this whole room. One with more conditions, such as
/// "from Bob in this room", is the user's own and stays.
fn is_about(rule: &ConditionalPushRule, room_id: &RoomId) -> bool {
    matches!(
        rule.conditions.as_slice(),
        [PushCondition::EventMatch(only)]
            if only.key == "room_id" && only.pattern == room_id.as_str()
    )
}

/// The mode that `rules` give this room.
pub fn current(rules: &Ruleset, room_id: &RoomId) -> RoomNotifications {
    let notifies = |actions: &[Action]| actions.iter().any(Action::should_notify);
    if rules
        .override_
        .iter()
        .any(|rule| rule.enabled && is_about(rule, room_id) && !notifies(&rule.actions))
    {
        return RoomNotifications::Mute;
    }
    match rules
        .room
        .iter()
        .find(|rule| rule.enabled && rule.rule_id == *room_id)
    {
        Some(rule) if notifies(&rule.actions) => RoomNotifications::All,
        Some(_) => RoomNotifications::Mentions,
        None => RoomNotifications::Default,
    }
}

/// What has to change so that the room has the mode `wanted`.
pub fn steps(rules: &Ruleset, room_id: &RoomId, wanted: RoomNotifications) -> Vec<Step> {
    if current(rules, room_id) == wanted {
        return Vec::new();
    }
    let own = |rule: &&ConditionalPushRule| is_about(rule, room_id) || rule.rule_id == *room_id;
    let old = rules
        .override_
        .iter()
        .filter(own)
        .map(|rule| (RuleKind::Override, rule.rule_id.clone(), rule.enabled))
        .chain(
            rules
                .room
                .iter()
                .filter(|rule| rule.rule_id == *room_id)
                .map(|rule| (RuleKind::Room, rule.rule_id.to_string(), rule.enabled)),
        )
        .chain(
            rules
                .underride
                .iter()
                .filter(own)
                .map(|rule| (RuleKind::Underride, rule.rule_id.clone(), rule.enabled)),
        );
    // The new rule takes the place of an enabled one with the same id. A disabled
    // one has to go first, or the new one would be disabled too. The others go
    // last, so that a failure in between leaves a rule.
    let kind = match wanted {
        RoomNotifications::Mute => Some(RuleKind::Override),
        RoomNotifications::All | RoomNotifications::Mentions => Some(RuleKind::Room),
        RoomNotifications::Default => None,
    };
    let (replaced, others): (Vec<_>, Vec<_>) =
        old.partition(|(of, id, _)| Some(of) == kind.as_ref() && id == room_id.as_str());
    let delete = |(kind, id, _)| Step::Delete(kind, id);
    replaced
        .into_iter()
        .filter(|(_, _, enabled)| !enabled)
        .map(delete)
        .chain(new_rule(room_id.to_owned(), wanted).map(Step::Set))
        .chain(others.into_iter().map(delete))
        .collect()
}

fn new_rule(room_id: OwnedRoomId, wanted: RoomNotifications) -> Option<NewPushRule> {
    Some(match wanted {
        RoomNotifications::Default => return None,
        RoomNotifications::Mentions => {
            NewPushRule::Room(NewSimplePushRule::new(room_id, Vec::new()))
        }
        RoomNotifications::All => NewPushRule::Room(NewSimplePushRule::new(
            room_id,
            vec![
                Action::Notify,
                Action::SetTweak(Tweak::Sound(SoundTweakValue::Default)),
            ],
        )),
        RoomNotifications::Mute => NewPushRule::Override(NewConditionalPushRule::new(
            room_id.to_string(),
            vec![PushCondition::EventMatch(EventMatchConditionData::new(
                "room_id".to_owned(),
                room_id.to_string(),
            ))],
            Vec::new(),
        )),
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::{RoomNotifications as Mode, Step, current, steps};
    use matrix_sdk::ruma::push::{RuleKind, Ruleset};
    use matrix_sdk::ruma::{room_id, user_id};

    const ROOM: &str = "!a:b.org";

    /// The rules every account has, with these beside them.
    fn rules(json: &serde_json::Value) -> Ruleset {
        let every = Ruleset::server_default(user_id!("@me:b.org"));
        let mut all = serde_json::to_value(every).unwrap();
        for kind in ["override", "room"] {
            let own = json[kind].as_array().cloned().unwrap_or_default();
            if let Some(list) = all[kind].as_array_mut() {
                // Behind the switch for all notifications, which stays first.
                let at = list.len().min(1);
                list.splice(at..at, own);
            } else {
                all[kind] = own.into();
            }
        }
        serde_json::from_value(all).unwrap()
    }

    fn muted(enabled: bool) -> serde_json::Value {
        serde_json::json!({
            "rule_id": ROOM, "default": false, "enabled": enabled, "actions": [],
            "conditions": [{"kind": "event_match", "key": "room_id", "pattern": ROOM}],
        })
    }

    fn room_rule(actions: &serde_json::Value) -> serde_json::Value {
        serde_json::json!({
            "rule_id": ROOM, "default": false, "enabled": true, "actions": actions,
        })
    }

    /// Does the steps, as a homeserver would.
    fn after(mut rules: Ruleset, wanted: Mode) -> Ruleset {
        for step in steps(&rules, room_id!("!a:b.org"), wanted) {
            match step {
                Step::Delete(kind, id) => rules.remove(kind, id).unwrap(),
                Step::Set(rule) => rules.insert(rule, None, None).unwrap(),
            }
        }
        rules
    }

    #[test]
    fn every_mode_can_become_every_other() {
        let room = room_id!("!a:b.org");
        let starts = [
            serde_json::json!({}),
            serde_json::json!({"override": [muted(true)]}),
            serde_json::json!({"override": [muted(false)]}),
            serde_json::json!({"room": [room_rule(&serde_json::json!([]))]}),
            serde_json::json!({"room": [room_rule(&serde_json::json!(["notify"]))]}),
            serde_json::json!({
                "override": [muted(true)], "room": [room_rule(&serde_json::json!(["notify"]))],
            }),
        ];
        for start in starts {
            for wanted in [Mode::All, Mode::Mentions, Mode::Mute, Mode::Default] {
                let done = after(rules(&start), wanted);
                assert_eq!(current(&done, room), wanted, "{start}");
                assert!(steps(&done, room, wanted).is_empty(), "{start}");
            }
        }
    }

    #[test]
    fn a_rule_that_works_is_replaced_without_a_gap() {
        let start = rules(&serde_json::json!({"room": [room_rule(&serde_json::json!([]))]}));
        let all = steps(&start, room_id!("!a:b.org"), Mode::All);
        assert!(matches!(all.as_slice(), [Step::Set(_)]), "{all:?}");
    }

    #[test]
    fn rules_about_something_else_stay() {
        let from_bob = serde_json::json!({
            "rule_id": "bob", "default": false, "enabled": true, "actions": [],
            "conditions": [
                {"kind": "event_match", "key": "room_id", "pattern": ROOM},
                {"kind": "event_match", "key": "sender", "pattern": "@bob:b.org"},
            ],
        });
        let mut other = muted(true);
        other["rule_id"] = "!c:b.org".into();
        other["conditions"][0]["pattern"] = "!c:b.org".into();
        let start = rules(&serde_json::json!({"override": [from_bob, other]}));
        let room = room_id!("!a:b.org");
        assert_eq!(current(&start, room), Mode::Default);
        let done = after(after(start, Mode::Mute), Mode::Default);
        assert!(done.get(RuleKind::Override, "bob").is_some());
        assert_eq!(current(&done, room_id!("!c:b.org")), Mode::Mute);
    }
}
