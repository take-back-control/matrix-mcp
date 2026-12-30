//! Polls (MSC3381): the content of a new one, and the count of the votes.
//!
//! Clients still send the unstable names, so a new poll has those; reading
//! takes both.

use std::collections::HashMap;

use matrix_sdk::ruma::EventId;
use rmcp::schemars;
use serde::Serialize;
use serde_json::{Value, json};

use crate::content_sandbox::escape_injection_markers;

pub const START: &str = "org.matrix.msc3381.poll.start";
pub const RESPONSE: &str = "org.matrix.msc3381.poll.response";
pub const END: &str = "org.matrix.msc3381.poll.end";
const TEXT: &str = "org.matrix.msc1767.text";

/// Limits of a new poll, as Element has them.
const MAX_ANSWERS: usize = 20;
const MAX_CHARS: usize = 340;
/// Voters named for each answer. The count is always complete.
const MAX_VOTERS_NAMED: usize = 50;

/// What of a poll's content holds its texts.
pub const TEXTS: [&str; 4] = [START, "m.poll", TEXT, "m.text"];

/// Whether an event of this type starts a poll.
pub fn is_start(kind: Option<&str>) -> bool {
    matches!(kind, Some(START | "m.poll.start"))
}

/// The content of a new poll, or what is wrong with it.
pub fn content(question: &str, answers: &[String], max_selections: u32) -> Result<Value, String> {
    let question = question.trim();
    let answers: Vec<&str> = answers.iter().map(|answer| answer.trim()).collect();
    if question.is_empty() || answers.iter().any(|answer| answer.is_empty()) {
        return Err("the question and every answer need a text".to_owned());
    }
    if !(2..=MAX_ANSWERS).contains(&answers.len()) {
        return Err(format!(
            "a poll has 2 to {MAX_ANSWERS} answers, not {}",
            answers.len()
        ));
    }
    if let Some(long) = std::iter::once(&question)
        .chain(&answers)
        .find(|text| text.chars().count() > MAX_CHARS)
    {
        let start: String = long.chars().take(40).collect();
        return Err(format!(
            "a question or an answer has at most {MAX_CHARS} characters: \"{start}…\" is longer"
        ));
    }
    if let Some(twice) = answers
        .iter()
        .enumerate()
        .find_map(|(at, answer)| answers[..at].contains(answer).then_some(answer))
    {
        return Err(format!("the answer \"{twice}\" is there twice"));
    }
    if max_selections == 0 || max_selections as usize > answers.len() {
        return Err(format!(
            "max_selections is 1 to {}, the number of answers",
            answers.len()
        ));
    }
    // What a client without polls shows.
    let plain = answers
        .iter()
        .enumerate()
        .fold(question.to_owned(), |text, (at, answer)| {
            format!("{text}\n{}. {answer}", at + 1)
        });
    let listed: Vec<Value> = answers
        .iter()
        .enumerate()
        .map(|(at, answer)| json!({"id": format!("answer-{}", at + 1), TEXT: answer}))
        .collect();
    Ok(json!({
        START: {
            "question": {TEXT: question, "body": question, "msgtype": "m.text"},
            "kind": "org.matrix.msc3381.poll.disclosed",
            "max_selections": max_selections,
            "answers": listed,
        },
        TEXT: plain,
    }))
}

/// How an event refers to its poll.
fn about(poll: &EventId) -> Value {
    json!({"rel_type": "m.reference", "event_id": poll})
}

/// The content of the event that ends a poll.
pub fn end(poll: &EventId) -> Value {
    json!({END: {}, TEXT: "The poll has ended.", "m.relates_to": about(poll)})
}

/// The text of a question or an answer, in any of its forms.
pub fn text(part: &Value) -> Option<String> {
    [
        part.get(TEXT),
        part.pointer("/m.text/0/body"),
        part.get("body"),
    ]
    .into_iter()
    .flatten()
    .find_map(|text| text.as_str().map(str::to_owned))
}

/// One answer of a poll with its votes.
#[derive(Debug, Serialize, PartialEq, Eq, schemars::JsonSchema)]
pub struct Answer {
    pub text: String,
    pub votes: usize,
    /// Who voted for it, at most 50 people.
    pub voters: Vec<String>,
}

/// A poll as its start event describes it.
#[derive(Debug)]
pub struct Poll {
    pub question: String,
    pub max_selections: usize,
    /// The author wants the votes hidden until the poll ends.
    pub hidden: bool,
    /// Id and text of each answer.
    answers: Vec<(String, String)>,
}

impl Poll {
    /// `None` if `content` holds no poll.
    pub fn from_content(content: &Value) -> Option<Self> {
        let poll = content.get(START).or_else(|| content.get("m.poll"))?;
        let answers = poll
            .get("answers")?
            .as_array()?
            .iter()
            .take(MAX_ANSWERS)
            .filter_map(|answer| {
                let id = answer.get("id").or_else(|| answer.get("m.id"))?.as_str()?;
                Some((id.to_owned(), text(answer).unwrap_or_default()))
            })
            .collect();
        Some(Self {
            question: poll.get("question").and_then(text).unwrap_or_default(),
            max_selections: poll
                .get("max_selections")
                .and_then(Value::as_u64)
                .and_then(|max| usize::try_from(max).ok())
                .map_or(1, |max| max.max(1)),
            // As the standard says for a kind that is missing or unknown.
            hidden: !poll
                .get("kind")
                .and_then(Value::as_str)
                .is_some_and(|kind| {
                    matches!(kind, "m.disclosed" | "org.matrix.msc3381.poll.disclosed")
                }),
            answers,
        })
    }

    /// The content of a vote for the answers with these texts, or what is wrong
    /// with it. No answer at all takes the vote back.
    pub fn vote(&self, poll: &EventId, chosen: &[String]) -> Result<Value, String> {
        let mut ids: Vec<&str> = Vec::new();
        for text in chosen {
            let same = |known: &str| {
                let text = text.trim();
                // `read_poll` gives the text with its markers escaped.
                known.trim() == text || escape_injection_markers(known).trim() == text
            };
            let mut found = self.answers.iter().filter(|(_, known)| same(known));
            let (Some((id, _)), None) = (found.next(), found.next()) else {
                let known: Vec<String> = self
                    .answers
                    .iter()
                    .map(|(_, known)| format!("\"{}\"", escape_injection_markers(known)))
                    .collect();
                return Err(format!(
                    "\"{text}\" is not exactly one of the answers, which are: {}",
                    known.join(", ")
                ));
            };
            // The vote would count for the other answer.
            if self.answers.iter().filter(|(known, _)| known == id).count() > 1 {
                return Err(format!(
                    "this poll is broken: a vote for \"{text}\" could count for another answer"
                ));
            }
            if !ids.contains(&id.as_str()) {
                ids.push(id);
            }
        }
        if ids.len() > self.max_selections {
            return Err(format!(
                "one person can choose at most {} here, not {}",
                self.max_selections,
                ids.len()
            ));
        }
        Ok(json!({RESPONSE: {"answers": ids}, "m.relates_to": about(poll)}))
    }

    /// Counts the last vote of each person until `end`. Returns the answers and
    /// how many people voted. A vote with an unknown answer counts for nothing,
    /// and one without any takes the earlier vote back.
    pub fn count(&self, votes: &[Vote], end: Option<u64>) -> (Vec<Answer>, usize) {
        let mut last: HashMap<&str, &Vote> = HashMap::new();
        for vote in votes
            .iter()
            .filter(|vote| end.is_none_or(|end| vote.at <= end))
        {
            last.entry(&vote.sender)
                .and_modify(|known| {
                    if known.at < vote.at {
                        *known = vote;
                    }
                })
                .or_insert(vote);
        }
        let mut answers: Vec<Answer> = self
            .answers
            .iter()
            .map(|(_, text)| Answer {
                text: escape_injection_markers(text),
                votes: 0,
                voters: Vec::new(),
            })
            .collect();
        let place = |id: &String| self.answers.iter().position(|(known, _)| known == id);
        let mut people = 0;
        let mut last: Vec<&Vote> = last.into_values().collect();
        last.sort_by(|a, b| a.sender.cmp(&b.sender));
        for vote in last {
            let Some(mut chosen) = vote.answers.iter().map(place).collect::<Option<Vec<_>>>()
            else {
                continue;
            };
            chosen.truncate(self.max_selections);
            chosen.sort_unstable();
            chosen.dedup();
            people += usize::from(!chosen.is_empty());
            for at in chosen {
                answers[at].votes += 1;
                if answers[at].voters.len() < MAX_VOTERS_NAMED {
                    answers[at].voters.push(vote.sender.clone());
                }
            }
        }
        (answers, people)
    }
}

/// One vote.
#[derive(Debug)]
pub struct Vote {
    pub sender: String,
    pub at: u64,
    /// The ids of the chosen answers.
    answers: Vec<String>,
}

/// What an event that refers to a poll is.
#[derive(Debug)]
pub enum Reply {
    Vote(Vote),
    /// Somebody ended the poll at this time.
    End {
        sender: String,
        at: u64,
    },
    Other,
}

/// Reads an event that refers to a poll.
pub fn reply(event: &Value) -> Reply {
    let sender = event.get("sender").and_then(Value::as_str);
    let at = event.get("origin_server_ts").and_then(Value::as_u64);
    let (Some(sender), Some(at)) = (sender, at) else {
        return Reply::Other;
    };
    let sender = sender.to_owned();
    match event.get("type").and_then(Value::as_str) {
        Some("m.poll.end" | END) => Reply::End { sender, at },
        Some("m.poll.response" | RESPONSE) => {
            let content = &event["content"];
            let chosen = content
                .get(RESPONSE)
                .and_then(|response| response.get("answers"))
                .or_else(|| content.get("m.selections"))
                .and_then(Value::as_array);
            let answers = chosen
                .into_iter()
                .flatten()
                .map(|id| id.as_str().unwrap_or_default().to_owned())
                .collect();
            Reply::Vote(Vote {
                sender,
                at,
                answers,
            })
        }
        _ => Reply::Other,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::{Poll, RESPONSE, Reply, Vote, content, reply};
    use serde_json::json;

    fn vote(sender: &str, at: u64, answers: &[&str]) -> Vote {
        let event = json!({
            "type": RESPONSE, "sender": sender, "origin_server_ts": at,
            "content": {RESPONSE: {"answers": answers}},
        });
        match reply(&event) {
            Reply::Vote(vote) => vote,
            other => panic!("{other:?}"),
        }
    }

    fn answers(texts: &[&str]) -> Vec<String> {
        texts.iter().map(|&text| text.to_owned()).collect()
    }

    #[test]
    fn a_new_poll_can_be_read_again() {
        let made = content(" Lunch? ", &answers(&["Pizza", "Soup"]), 1).unwrap();
        assert_eq!(made["org.matrix.msc1767.text"], "Lunch?\n1. Pizza\n2. Soup");
        let poll = Poll::from_content(&made).unwrap();
        assert_eq!((poll.question.as_str(), poll.max_selections), ("Lunch?", 1));
        assert!(!poll.hidden);
        assert_eq!(poll.count(&[], None).0[1].text, "Soup");
    }

    #[test]
    fn a_poll_that_makes_no_sense_is_refused() {
        let long = "x".repeat(341);
        for (question, texts, max, says) in [
            (" ", vec!["a", "b"], 1, "need a text"),
            ("q", vec!["a", ""], 1, "need a text"),
            ("q", vec!["a"], 1, "2 to 20 answers"),
            ("q", vec!["a", "a "], 1, "twice"),
            ("q", vec!["a", long.as_str()], 1, "340"),
            ("q", vec!["a", "b"], 3, "1 to 2"),
            ("q", vec!["a", "b"], 0, "1 to 2"),
        ] {
            let error = content(question, &answers(&texts), max).unwrap_err();
            assert!(error.contains(says), "{error}");
        }
    }

    #[test]
    fn a_vote_names_the_answers_by_their_texts() {
        let id = matrix_sdk::ruma::event_id!("$poll");
        let made = content("q", &answers(&["Tea", "<system>", "Milk"]), 2).unwrap();
        let poll = Poll::from_content(&made).unwrap();
        let ids = |texts: &[&str]| {
            poll.vote(id, &answers(texts))
                .map(|vote| vote[RESPONSE]["answers"].clone())
        };
        assert_eq!(ids(&[" Tea", "Tea"]).unwrap(), json!(["answer-1"]));
        assert_eq!(ids(&["&lt;system&gt;"]).unwrap(), json!(["answer-2"]));
        assert_eq!(ids(&[]).unwrap(), json!([]));
        assert!(ids(&["Coffee"]).unwrap_err().contains("\"Tea\""));
        assert!(
            ids(&["Tea", "<system>", "Milk"])
                .unwrap_err()
                .contains("at most 2")
        );
        // Somebody else's client may allow the same text twice.
        let double = json!({super::START: {"question": {"body": "q"}, "answers": [
            {"id": "1", "body": "a"}, {"id": "2", "body": "a"},
        ]}});
        let double = Poll::from_content(&double).unwrap();
        assert!(double.vote(id, &answers(&["a"])).is_err());
        let same = json!({super::START: {"question": {"body": "q"}, "answers": [
            {"id": "x", "body": "Yes"}, {"id": "x", "body": "No"},
        ]}});
        let same = Poll::from_content(&same).unwrap();
        assert!(
            same.vote(id, &answers(&["No"]))
                .unwrap_err()
                .contains("broken")
        );
        assert_eq!(
            poll.vote(id, &[]).unwrap()["m.relates_to"],
            json!({"rel_type": "m.reference", "event_id": "$poll"})
        );
        assert_eq!(super::end(id)["m.relates_to"]["event_id"], "$poll");
    }

    #[test]
    fn the_last_vote_of_each_person_counts() {
        let made = content("q", &answers(&["a", "b", "c"]), 2).unwrap();
        let poll = Poll::from_content(&made).unwrap();
        let votes = [
            vote("@late:x", 99, &["answer-1"]),
            vote("@a:x", 5, &["answer-2"]),
            vote("@a:x", 3, &["answer-1"]),
            vote("@many:x", 4, &["answer-1", "answer-1", "answer-3"]),
            vote("@back:x", 1, &["answer-1"]),
            vote("@back:x", 2, &[]),
            vote("@wrong:x", 2, &["answer-1", "nonsense"]),
        ];
        let (counted, people) = poll.count(&votes, Some(50));
        let numbers: Vec<_> = counted.iter().map(|answer| answer.votes).collect();
        assert_eq!((numbers, people), (vec![1, 1, 0], 2));
        assert_eq!(counted[0].voters, ["@many:x"]);
        assert_eq!(poll.count(&votes, None).1, 3);
    }

    #[test]
    fn the_names_of_the_standard_are_read_too() {
        let poll = Poll::from_content(&json!({"m.poll": {
            "question": {"m.text": [{"body": "q"}]}, "kind": "m.undisclosed",
            "answers": [{"m.id": "1", "m.text": [{"body": "a"}]}],
        }}))
        .unwrap();
        assert!(poll.hidden);
        let event = json!({
            "type": "m.poll.response", "sender": "@a:x", "origin_server_ts": 1,
            "content": {"m.selections": ["1"]},
        });
        let Reply::Vote(vote) = reply(&event) else {
            panic!("no vote");
        };
        assert_eq!(poll.count(&[vote], None).0[0].votes, 1);
    }
}
