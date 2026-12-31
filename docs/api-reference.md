# API Reference

Arguments and return shapes for the most-used tools. The
[README](../README.md#what-it-can-do) lists all of them.

Tools use Streamable HTTP (JSON-RPC 2.0). Authentication: Bearer token
issued by MAS, passed in the `Authorization` header.

Rate limits: 60 reads/min, 30 writes/min per identity (defaults).
Returns error code `-32029` (`RATE_LIMITED`) when exceeded. Opening MCP
sessions is limited too and returns HTTP 429 when exceeded. For the limits see
the [README configuration table](../README.md#configuration).

---

## whoami

Return the authenticated Matrix user id and device id.

**Category:** read  
**Params:** none

**Returns:**
```json
{
  "mxid": "@alice:example.com",
  "device_id": "MATRIXMCP-Q2W5W6DD"
}
```

`device_id` may be `null` if MAS did not include it in the introspection
response and it could not be parsed from the scope string.

---

## list_joined_rooms

List Matrix rooms the authenticated user has joined.

**Category:** read  
**Params:** none

**Returns:**
```json
{
  "rooms": [
    {
      "room_id": "!abc:example.com",
      "display_name": "General",
      "topic": "General chat",
      "encrypted": true
    }
  ]
}
```

A room with a notification setting of its own has it in `notifications`: `all`,
`mentions` or `mute`.
A space also has `"is_space": true`. Its rooms are in `get_space_hierarchy`.
`"suspicious": true` marks a name or topic that looks like a prompt injection, also in
`room_info`, `room_members`, `users_search`, `users_get_profile`, `invites_list` and
`get_space_hierarchy`.

---

## read_message

Read one event by `room_id` and `event_id`, such as a pinned message or the one
in `in_reply_to`.

**Category:** read  
**Returns:** one event, as in `read_recent_messages`, with its whole text

---

## read_recent_messages

Read events from a Matrix room. By default this returns the latest page
newest-first (`direction: "backward"`). The SDK decrypts E2EE rooms if this
device is cross-signed. Events that cannot be decrypted return
`status: "unable_to_decrypt"` with a null event body. A text over 4,000
characters is cut and says how much is missing; `read_message` has all of it.

Pagination uses Matrix batch tokens. To walk back through encrypted history,
call once without `from`, then pass the returned `end_token` as `from` on the
next call. Repeat until `end_token` is `null` or the desired point is reached.

**Category:** read  
**Params:**

| Param | Type | Default | Notes |
|---|---|---|---|
| `room_id` | string | required | Matrix room id, e.g. `!abc:example.com` |
| `limit` | integer | `50` | Max events to return. Capped at 200. |
| `from` | string | `null` | Opaque pagination token. Use the previous response's `end_token` to keep paging. |
| `to` | string | `null` | Optional stop token for bounded reads. Usually omitted. |
| `direction` | string | `"backward"` | `"backward"` for newer-to-older pages, `"forward"` for older-to-newer pages from a token. |
| `room_changes` | boolean | `false` | Also return changes of the room: joins and leaves, name, topic, rights, deletions. |

**Returns:**
```json
{
  "events": [
    {
      "event_id": "$abc123:example.com",
      "sender": "@alice:example.com",
      "origin_server_ts": 1747267200000,
      "sent": "2025-05-15T00:00:00Z",
      "status": "decrypted",
      "event": { "type": "m.room.message", "content": { "msgtype": "m.text" } },
      "in_reply_to": null,
      "is_thread_root": false,
      "thread_event_count": null,
      "untrusted_body": "<matrix:message trust=\"external\">\nHello\n</matrix:message>",
      "suspicious": false
    }
  ],
  "start_token": "s123_456_7_8_9",
  "end_token": "t123_400_7_8_9",
  "direction": "backward"
}
```

`status` is one of `"plaintext"`, `"decrypted"`, `"unable_to_decrypt"`.
Read `untrusted_body` rather than the raw body: injection markers in it are
escaped. `suspicious` is true when the body looks like a prompt injection.
For a message its sender corrected, `untrusted_body` has the current text and
`edited` is `true`. Only `read_message` still has the first text, in `event`. The correction itself is
an event of its own, with the id of that message in `replaces`.
`unencrypted` is `true` when a message came without encryption although the room is
encrypted: the homeserver can have written it in the name of `sender`. Of a message with
`edited` that is only true of `event`, as only an encrypted correction counts there.

---

## read_thread

Read events in a Matrix thread (MSC3440 / spec v1.4+), newest first.
Uses `GET /_matrix/client/v1/rooms/{room_id}/relations/{event_id}/m.thread`.
The root event itself is not included.

**Category:** read  
**Params:**

| Param | Type | Default | Notes |
|---|---|---|---|
| `room_id` | string | required | Matrix room id |
| `root_event_id` | string | required | Event id of the thread root |
| `limit` | integer | `50` | Max events. Capped at 200. |
| `from` | string? | `null` | `end_token` of the previous call, for older events |

**Returns:** `events`, as in `read_recent_messages`, and `end_token` (`null` when there are no more)

---

## send_text_message

Send a text message to a Matrix room. Body is rendered as Markdown for
`formatted_body`. In encrypted rooms the message is encrypted.

**Category:** write  
**Params:**

| Param | Type | Default | Notes |
|---|---|---|---|
| `room_id` | string | required | Matrix room id |
| `body` | string | required | Message body (Markdown). Max 64 KiB. |
| `reply_to_event_id` | string | `null` | Event to reply to. If it is in a thread or is its first message, the reply goes to that thread. |

**Returns:**
```json
{ "event_id": "$newEvent:example.com" }
```

---

## verify_status

Report the cross-signing / verification status of this matrix-mcp device.

**Category:** read  
**Params:** none

**Returns:**
```json
{
  "cross_signed": true,
  "user_has_master_key": true,
  "message": "matrix-mcp device is cross-signed; E2EE rooms are accessible."
}
```

If `cross_signed` is false, `message` contains instructions for the user.

---

## room_info

Return metadata about a joined Matrix room. Only works for rooms the
caller is currently joined to.

**Category:** read  
**Params:**

| Param | Type | Default | Notes |
|---|---|---|---|
| `room_id` | string | required | Matrix room id |

**Returns:**
```json
{
  "room_id": "!abc:example.com",
  "display_name": "General",
  "name": "General",
  "topic": "General chat",
  "encrypted": true,
  "joined_members_count": 42,
  "active_members_count": 45,
  "my_power_level": 50,
  "is_room_creator": false,
  "notifications": "default"
}
```

`notifications` is `all`, `mentions`, `mute` or `default` (the account's general
setting). `my_power_level` is `null` for v12+ room creators (`is_room_creator: true`).

---

## read_room_verification_state

Read current membership and encryption directly from the homeserver for one
small room. Unlike cached `room_members`/`get_room_state`, this performs live
`joined_members` → encryption → `joined_members` reads using the authenticated
caller's presented token and authenticated request identity. It does not acquire
or initialize an SDK client/store. The two member sets must agree and include the caller.
This is a bounded observation, not a lock against changes after the read.

**Category:** read. Full `/mcp` surface only; no additional OAuth scopes.

| Param | Type | Default | Notes |
|---|---|---|---|
| `room_id` | string | required | Exact full Matrix room ID; no alias/localpart repair. |
| `max_members` | integer | `16` | 1–16. Refuse larger rooms; never truncate. |

Returns `source: "homeserver"`, exact `room_id` and caller `user_id`, sorted
`joined_user_ids`, `encryption_algorithm` (null if no encryption state),
`observed_at_unix_ms` (before the final membership read) and `truncated: false`.
No member display names, avatars or messages are returned. A caller requiring an
encrypted two-person room must check that exact membership and algorithm.

Redirects are disabled. Membership responses are bounded at 64 KiB, encryption
at 4 KiB while streaming; each request has a 5-second timeout and the whole read
an 8-second deadline. Invalid, incomplete, oversized, forbidden or changed
membership fails closed. Upstream error bodies and credentials are not returned.

---

## room_members

List joined members of a Matrix room with display name, avatar, and
power level.

**Category:** read  
**Params:**

| Param | Type | Default | Notes |
|---|---|---|---|
| `room_id` | string | required | Matrix room id |
| `limit` | integer | `200` | Max members. Capped at 1000. Rooms above 1000 joined members are refused before enumeration. |

**Returns:**
```json
{
  "members": [
    {
      "mxid": "@alice:example.com",
      "display_name": "Alice",
      "avatar_url": "mxc://example.com/abc",
      "power_level": 100,
      "is_room_creator": false
    }
  ],
  "total": 42
}
```

`total` is the room's actual joined-member count. If `members.len() < total`,
the response was truncated.

---

## get_unread_summary

Summarise rooms with unread messages, sorted by latest activity (newest
first).

**Category:** read  
**Params:**

| Param | Type | Default | Notes |
|---|---|---|---|
| `message_events_only` | boolean | `false` | Leave out rooms whose latest event is a call invite or poll event. |

**Returns:**
```json
{
  "rooms": [
    {
      "room_id": "!abc:example.com",
      "display_name": "General",
      "encrypted": true,
      "unread_messages": 5,
      "unread_notifications": 2,
      "unread_mentions": 1,
      "latest_event_id": "$abc:example.com",
      "latest_event_type": "m.room.encrypted",
      "latest_sender": "@alice:example.com",
      "latest_origin_server_ts": 1747267200000,
      "latest_sent": "2025-05-15T00:00:00Z",
      "latest_unreadable": true
    }
  ],
  "total_unread_rooms": 3,
  "total_unread_messages": 12,
  "note": "In 1 room the newest message cannot be read here …"
}
```

`latest_*` is the newest message, sticker, poll or call. `latest_unreadable`
appears when this device has no key for it, and `note` then says what to do.
Otherwise `latest_text` has the first 200 characters of its current text.
`latest_unencrypted` is `true` when that text came without encryption although
the room is encrypted: the homeserver can have written it in the name of
`latest_sender`. `search_messages` marks such a hit with `unencrypted`.

`unread_messages` and `total_unread_messages` are lower limits: there can be
more unread messages, not fewer.

---

## mark_read

Mark a room (or a specific event) as read by sending an unthreaded read
receipt.

**Category:** write  
**Params:**

| Param | Type | Default | Notes |
|---|---|---|---|
| `room_id` | string | required | Matrix room id |
| `event_id` | string | `null` | Event to mark. If omitted, uses the room's latest event. |

**Returns:**
```json
{ "room_id": "!abc:example.com", "event_id": "$abc:example.com" }
```

---

## send_reaction

Add an emoji reaction to a Matrix event. Reactions are non-E2EE per
MSC2677 – the `key` is visible to everyone in the room.

**Category:** write  
**Params:**

| Param | Type | Default | Notes |
|---|---|---|---|
| `room_id` | string | required | Matrix room id |
| `event_id` | string | required | Target event id |
| `key` | string | required | Reaction key, usually an emoji e.g. `"👍"` |

**Returns:**
```json
{ "event_id": "$reactionEvent:example.com" }
```

---

## send_poll

Start a poll that everybody in the room can vote in. The votes are visible at once.

**Category:** write  
**Params:**

| Param | Type | Default | Notes |
|---|---|---|---|
| `room_id` | string | required | Matrix room id |
| `question` | string | required | At most 340 characters |
| `answers` | string[] | required | 2 to 20, each at most 340 characters |
| `max_selections` | integer | 1 | How many answers one person can choose |

**Returns:** `event_id`, for `read_poll`.

---

## read_poll

Count the votes of a poll. The last vote of each person counts, up to the end of
the poll. If its sender wants the votes hidden until then, `hidden` is `true` and
there are none.

**Category:** read  
**Params:** `room_id`, `event_id`

**Returns:**
```json
{
  "sender": "@alice:example.com",
  "question": "Lunch?",
  "answers": [
    { "text": "Pizza", "votes": 1, "voters": ["@bob:example.com"] },
    { "text": "Soup", "votes": 0 }
  ],
  "max_selections": 1,
  "people": 1,
  "ended": false,
  "unreadable": 0,
  "truncated": false
}
```

`unencrypted` is `true` when this question and these answers came without encryption in
an encrypted room. After an encrypted correction they did not.

---

## vote_in_poll

Vote in a poll, change your vote or take it back. Others in the room see who voted
for what. A poll that has ended is refused.

**Category:** write  
**Params:**

| Param | Type | Default | Notes |
|---|---|---|---|
| `room_id` | string | required | Matrix room id |
| `event_id` | string | required | Event id of the poll |
| `answers` | string[] | required | The texts of the chosen answers, as `read_poll` gives them. Empty takes the vote back |

**Returns:** `event_id` of the vote.

---

## end_poll

End a poll that you started. This cannot be undone, and later votes do not count.

**Category:** write  
**Params:** `room_id`, `event_id`

**Returns:** `event_id` of the end, and in `result` the final count as `read_poll` gives it.

---

## set_room_favourite

Mark a room as a favourite in all your Matrix apps, or take the mark away.

**Category:** write  
**Params:** `room_id`, and `favourite`: `true` or `false`

**Returns:** `room_id` and `favourite`.

---

## set_room_notifications

Set what a room notifies you about, in all your Matrix apps.

**Category:** write  
**Params:** `room_id`, and `mode`: `all`, `mentions`, `mute` or `default`

**Returns:** `room_id`, `mode`, and the mode before it in `previous`.

---

## read_reactions

Read the reactions (`m.annotation` relations) on one event. Follows the
server's pagination up to a cap, newest first.

**Category:** read  
**Params:**

| Param | Type | Default | Notes |
|---|---|---|---|
| `room_id` | string | required | Matrix room id |
| `event_id` | string | required | Event whose reactions to read |
| `limit` | integer | 50 | Capped at 200 |

**Returns:**
```json
{
  "reactions": [
    {
      "event_id": "$reactionEvent:example.com",
      "annotates": "$target:example.com",
      "sender": "@alice:example.com",
      "key": "👍",
      "origin_server_ts": 1715000000000
    }
  ],
  "unreadable": 0,
  "truncated": false
}
```

`key` is exactly as the sender sent it, with no normalisation. **An empty
`reactions` list is only "nobody reacted" when `unreadable` is 0 and
`truncated` is false.** `unreadable` counts entries that could not be read
as a reaction on this event (undecryptable, malformed, or annotating a
different event), and `truncated` means the cap stopped the fetch before
the server's list ended. A failed request is an error, never an empty list.

---

## redact_message

Redact (delete) a Matrix event. The homeserver enforces ACLs – if your
power level is below the room's `redact` threshold, you get an error.

**Category:** write  
**Params:**

| Param | Type | Default | Notes |
|---|---|---|---|
| `room_id` | string | required | Matrix room id |
| `event_id` | string | required | Event to redact |
| `reason` | string | `null` | Optional reason |

**Returns:**
```json
{ "event_id": "$redactionEvent:example.com" }
```

The edits of the message by its own sender, and edits of these edits, are
redacted too. `remaining_edits` lists those that could not be and still hold the
text; redact each of them. `edits_unknown: true` means that the edits could not
all be listed, for example because the message was already deleted or has ten or
more edits. `message_not_found: true` means that the homeserver shows no event
with this id, so probably nothing was deleted.

---

## download_attachment

Download an attachment from a Matrix room event (`m.file`, `m.image`,
`m.audio`, or `m.video`) and return it as base64 — standard alphabet,
padded, no line breaks, so a strict decoder takes it with no fix-up.
`size_bytes` is the decoded length; compare the two to know the file
arrived whole. The SDK handles E2EE decryption transparently. Attachments larger than
`MATRIX_MCP_DOWNLOAD_MAX_BYTES` (default 5 MiB) are rejected before
any media I/O.

**Category:** read  
**Params:**

| Param | Type | Default | Notes |
|---|---|---|---|
| `room_id` | string | required | Matrix room id |
| `event_id` | string | required | Event id of the attachment message |

**Returns:**
```json
{
  "content_type": "image/png",
  "size_bytes": 12345,
  "body_base64": "iVBORw0KGgo...",
  "filename": "screenshot.png"
}
```

`unencrypted` is `true` when the file, or the message with it, came without encryption in
an encrypted room: the homeserver can have put the file there.

For a PNG, JPEG, GIF or WebP picture, recognised by its first bytes, `content`
holds an image block and a short text with name, type and size instead of a copy
of this JSON.

---

## send_image_from_url

Fetch an image from a public HTTPS URL, upload it to the homeserver
media repo, and post it as `m.image`. In an encrypted room the image is
encrypted before the upload, as in every tool that sends media. URL must be HTTPS. Redirects
limited to 3 hops and each hop is revalidated against the public-address
denylist. Fetch timeout 15 s. The body is stream-capped at
`MATRIX_MCP_UPLOAD_MAX_BYTES` (default 10 MiB) before buffering.

**Category:** write  
**Params:**

| Param | Type | Default | Notes |
|---|---|---|---|
| `room_id` | string | required | Matrix room id |
| `image_url` | string | required | HTTPS URL of the image |
| `caption` | string | `null` | Optional caption. If set, becomes `body`; URL basename becomes `filename`. |

**Returns:**
```json
{
  "event_id": "$imageEvent:example.com",
  "mxc_uri": "mxc://example.com/abc123"
}
```

---

## search_messages

Search Matrix room history using the homeserver's full-text search index
(`POST /_matrix/client/v3/search`). Results ordered by relevance.
The homeserver cannot search encrypted rooms. There this server reads the newest
messages itself and looks for all words of the query: up to 200 messages in each
of the 50 most recently active rooms, or 1,000 with `room_id`. `note` says what
was not searched, such as older messages or those without a key. Long texts are
cut as in `read_recent_messages`.

**Category:** read  
**Params:**

| Param | Type | Default | Notes |
|---|---|---|---|
| `query` | string | required | Full-text search query |
| `room_id` | string | `null` | Scope to one room. If omitted, searches all joined rooms. |
| `limit` | integer | `20` | Max results. Capped at 100. |

**Returns:**
```json
{
  "results": [
    {
      "event_id": "$abc:example.com",
      "room_id": "!abc:example.com",
      "sender": "@alice:example.com",
      "origin_server_ts": 1747267200000,
      "rank": 1.23,
      "untrusted_body": "<matrix:message trust=\"external\">\nHello world\n</matrix:message>",
      "suspicious": false
    }
  ],
  "total": 5
}
```

A corrected message comes once, with its new text and `"edited": true`. If only
the correction was found, `replaces` has the id of the message it corrects.

---

## join_room

Join a Matrix room by id or canonical alias. Returns the canonical room
id after joining.

**Category:** write  
**Params:**

| Param | Type | Default | Notes |
|---|---|---|---|
| `room_id_or_alias` | string | required | Room id (`!abc:server`) or alias (`#name:server`) |

**Returns:**
```json
{ "room_id": "!abc:example.com" }
```

---

## leave_room

Leave a Matrix room.

**Category:** write  
**Params:**

| Param | Type | Default | Notes |
|---|---|---|---|
| `room_id` | string | required | Matrix room id |

**Returns:**
```json
{ "room_id": "!abc:example.com" }
```

---

## invite_user

Invite a Matrix user to a room. The homeserver enforces ACL (power level
vs. `invite` threshold).

**Category:** write  
**Params:**

| Param | Type | Default | Notes |
|---|---|---|---|
| `room_id` | string | required | Matrix room id |
| `mxid` | string | required | MXID to invite, e.g. `@alice:example.com` |

**Returns:**
```json
{
  "room_id": "!abc:example.com",
  "mxid": "@alice:example.com"
}
```

---

## users_search

Find people by part of their display name or Matrix user id. An empty result may
only mean that the homeserver does not show the person: a default Synapse lists
only people who share a room with you or are in a public room.

**Category:** read  
**Params:**

| Param | Type | Default | Notes |
|---|---|---|---|
| `query` | string | required | Part of a name or user id |
| `limit` | integer | `10` | Max people. Capped at 50. |

**Returns:**
```json
{
  "users": [{ "user_id": "@alice:example.com", "display_name": "Alice" }],
  "limited": false
}
```

`limited` is true when there are more matches.
