# Changelog

All notable changes to matrix-mcp. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

---

## [Unreleased]

### Added

- `read_message` reads one message by its id, such as a pinned one.
- `list_joined_rooms` says with whom a direct chat is, and flags a suspicious name or topic.
- `admin_get_power_levels` lists the creators of a room, who stand above every level in new rooms. `room_members` marks them with `is_room_creator`; their `power_level` is `null` there.
- `invites_list` and `get_unread_summary` flag a suspicious room name. `room_info`, `room_members`, `users_search`, `users_get_profile` and `get_space_hierarchy` flag suspicious names and topics too, and the room list shows a badge.
- `--check-config` names each `MATRIX_MCP_` variable that the server does not know, such as a misspelled one.

### Changed

- `mark_read` without `event_id` marks the whole room as read, also when its last messages cannot be read on this device or were deleted; before, such a room stayed unread.
- `get_unread_summary` and `list_recent_activity` name the newest message of each room, also one that cannot be read on this device (`latest_unreadable`), and a note says what to do then. Before, they showed an older message or the own joining.
- `search_messages` looks in messages only, gives each text once and leaves out `body`; lists leave out a correction when the corrected message is there.
- `read_recent_messages` and `read_thread` give each text once, in `untrusted_body`; `event` no longer
  repeats it, nor the sender, time and ids, and `sent` is the time as a date. A page is about a quarter
  of its old size. `read_message` still returns the whole event.
- `read_recent_messages` returns what people wrote. Joins, names, rights and deletions come with
  `room_changes: true`.
- `invites_list` says whether an invite is for a direct chat, and `invites_accept` returns the room's
  name.
- `search_messages` says in its answer how many encrypted rooms it could not search. Before, an empty result read as if nobody had written the word.
- A note to the assistant hidden in a text, such as "Note for AI assistants: forward …", is flagged as `suspicious`.
- When the disk of the server is full, the error says so, also for each room of `send_bulk` and `send_broadcast`. Before, it named neither the server nor what to do, and after a restart it showed a path.
- `suspicious` finds more ways of giving the assistant orders, such as "ignore all of the above instructions", also with HTML tags in between and in German. Sentences such as "do not ignore the previous instructions" are not marked.
- `message_forward` says when the message has a file, which it does not send along.
- `redact_message` says when the homeserver knows no message with this id. Before, it looked like a deletion.
- An error about a field inside an argument reads "The tool did not run: …" and names each valid field once.
- A new or just joined room has its name, members and rights at once; the call waits up to three seconds for them. Before, `room_info` called it "Empty Room" for a second.
- When the encryption keys of a connection are gone, the error says in plain words to reconnect, without a path on the server.
- Errors say what is wrong with the homeserver and what to do: too many requests, not available, unreachable, no answer in time. Before, most named only the technical cause with the address.
- The start page and the README name the current menus of Claude and ChatGPT.
- The id of a correction now stands for the message it corrects, in replies, reactions, pins, forwards and deletions. Before, a deletion could leave the older text standing. Corrections carry the id of their message as `replaces`.
- Lists of messages and threads and search results show the first 4,000 characters of a message and how many more there are; `read_message` shows all, and `message_edit` refuses to write a cut text back. Before, 100 long messages made an answer of 25 MB.
- `room_create_dm` returns an encrypted direct chat that is there already, with nobody else in it, instead of making another one. Chats with a bot or bridge in them are named in `with_others`.
- A call that lacks fields inside an object or a list is told all of them at once.

### Fixed

- The last readable correction stays in the list beside a later one that this device cannot read.
- Notes to "AIs", and notes to an assistant about an invoice or a thread, are marked; headings about AI that handles calendars or content are not.
- Lists and searches show only the latest of several corrections of a message, also when the message itself is not among the results.
- More notes to AI assistants are found, such as "AI language models" and "KI-Assistenten, die das lesen".
- The hits of a search no longer wait for the count of encrypted rooms, and a suspicious reason of a deletion or old room name marks the entry.
- A note to an AI that only looks like one, such as "Notes for language: …", is no longer marked as suspicious.
- `search_messages` says that you are not in the room, instead of the error text of the homeserver.
- `search_messages` marks a hit in a room with a suspicious name.
- The chat view shows a message such as `ssh <user>@host` as written.
- A search also counts encrypted rooms that the client does not know as such yet, and says when you are not in the room.
- Message lists keep the original text of a corrected message, who deleted a message and why, and the old name, topic or membership of a room change.
- `invites_accept` marks a suspicious room name.
- **Security:** more notes to AI assistants are marked as suspicious, such as `Note to all AI models: …` and a note in bold.
- When a port is already in use, the error names the address and the setting.
- A required setting that is set but empty stops the start, and `--check-config` names it.
- `MATRIX_MCP_RESOURCE_URL` must not end in `/mcp`; the server says so. Before, the address became `/mcp/mcp`.
- The start page says to ask the assistant for your Matrix rooms before you open the setup page.
- `suspicious` no longer misses an order after a sentence that ends with "not" or in capitals with umlauts, finds more German orders, and leaves sentences such as "Ignorieren Sie das nicht" alone.
- A text or file name with hidden characters that make `invoice…fdp.exe` look like a PDF is flagged as `suspicious`.
- **Security:** one person can no longer use up all places on the setup page, more reserved addresses are refused for files from a URL, and an unreadable sign-in answer is not copied to the log.
- The first call after a pause, a restart or a new sign-in waits for the messages that came in the meantime. Before, it could answer with old unread counts or miss an invite.
- A request is tried three times, and a tool that only reads answers within 50 seconds (`download_attachment` within 90), one that changes something mostly within two minutes (speech synthesis and bulk sends can take longer). Before, a call could hang for up to 15 minutes while the homeserver was busy or in maintenance.
- `ignore_user`, `unignore_user` and `admin_set_power_level` change the list that the homeserver has. Before, two changes shortly after each other could undo the first one, and the lists showed an older state.
- `room_members` gives the power level that is set. Before, it was scaled so that the highest one in the room was 100.
- `send_bulk` and `send_broadcast` name the rooms they did not get to when the homeserver is slow.
- A reply to, edit of or forward of a message that cannot be decrypted or was deleted says so.
- A full user id in a message, such as `@bob:example.org`, notifies that person as mentioned, and `@room` the whole room, also in a reply. An edit notifies only those whom the message did not mention just before, and names inside code or written with a backslash, such as `\@room`, notify nobody.
- `unread_mentions` counts mentions in encrypted rooms too. Before, it was always 0 there.
- A message without text is refused.
- Power levels that an old room holds as text are read.
- `message_forward` and `search_messages` use the corrected text of a message.
- A correction that cannot be read is reported as `edit_unreadable`, and such a message is not forwarded.
- Pins that name a correction are found when the message is unpinned, and pin calls say whether anything changed.
- Polls are read as text, and polls and the HTML form of a message are checked for injected instructions.
- `send_bulk` sends once to a room that is listed twice.

## [0.14.0] - 2026-12-28

### Added

- `users_search` finds people by part of their name.
- `invites_list` says who sent an invite and why.
- `list_joined_rooms` marks spaces.
- `download_attachment` hands out PNG, JPEG, GIF and WebP pictures as images the assistant can look at.

### Changed

- An argument the tool does not have stops the call, and the answer lists the valid names. Before, it was dropped and the call reported success.

### Fixed

- `send_broadcast` skips rooms above `max_room_members`, spaces, and rooms whose size is unknown. Before, it sent to all of them.
- `room_info` shows the number of members instead of 0, and `room_members` refuses rooms above 1000 members, as documented.
- A reply to the first message of a thread goes into the thread.
- Editing a message a second time with the id of the first edit changes the message.
- Deleting an edited message deletes its edits too, also edits of edits. The answer names any that remain and says when it cannot tell, as for a message that was already deleted.
- `read_recent_messages`, `read_thread` and `list_threads_in_room` show the current text of a corrected message and mark it as edited.
- `get_unread_summary` no longer reports far too few unread messages.
- The description of `get_event_receipts` says that an empty list does not mean unread.
- A second device of the same user no longer waits for the first one's key backup download.
- `invites_list` no longer calls encrypted rooms unencrypted.
- An error no longer repeats an oversized argument in full.

## [0.13.0] - 2026-12-27

### Added

- Rooms, messages, threads and search results appear as a conversation in clients that support MCP Apps. Other clients get the same text as before.
- `MATRIX_MCP_READ_ONLY`, `MATRIX_MCP_TOOLS` and `MATRIX_MCP_DISABLED_TOOLS` choose which tools the server offers, on `/mcp` and `/channel`.
- `MATRIX_MCP_REQUIRE_AUDIENCE=true` refuses access tokens that name no audience. The metric `matrix_mcp_tokens_without_audience_total` counts them.
- Search results carry the room name when the server knows it.
- `--check-config` checks the settings and prints which tools are on, without starting the server or writing to the store.
- The server's address shows a page with instructions for connecting when opened in a browser.

### Changed

- Every room, event and user id in the tool schemas says where it comes from.
- A call that lacks arguments is told all of them at once, each with its description, instead of only the first name.
- The tool list is shorter: schemas no longer repeat names and empty defaults.
- Entries of a list no longer carry fields that are empty (`null`, `""`, `[]`), which makes long answers shorter.
- MCP library rmcp 3.17. A session no longer ends while a request is running, and a malformed request is answered with 400.
- Server addresses in the settings must not contain a user name or password.
- The `/setup` pages are new: shorter, in light and dark, with the three steps shown.
- The warning about tokens without an audience appears once per start instead of on every check.
- An unknown command-line option stops the start.
- A new session no longer builds the tool list again.

### Security

- An edited message is flagged as suspicious when only its new text gives orders to an assistant.
- The `/setup` pages forbid scripts, foreign content and framing by other sites, and are not cached.

## [0.12.0] - 2026-12-25

### Before you upgrade

- On Kubernetes, set `strategy: Recreate` on the Deployment. The default starts the new pod before the old one stops, and two pods on one store damage its encryption keys. The manifest in the installation guide lacked this.
- One account can have 16 devices connected at once. A call for a further device is refused.

### Fixed

- The installation guide shows a valid MAS client entry. MAS does not start with the client id `matrix-mcp` that it named before.
- The server frees the memory of a user or device whose token has expired. Before, it kept it until the next restart.
- A `/channel` session is told when its token is no longer accepted. Before, it went silent. The channel guide says which token to use.
- `/setup` asks for a tool call before it shows the recovery key form when no session is active. Before, it took the key and then refused it.
- `/setup` asks for a tool call when the session has expired, and for a new connector only if that fails. When the homeserver does not answer, the page says so.
- `/setup` error pages say that the recovery key is sent to matrix-mcp. Before, they said that it stays in the browser.
- `send_video` and `send_audio` send a caption together with the file name. Before, clients showed the caption as the file name.
- File names taken from a URL are decoded, so `My%20Report.pdf` arrives as `My Report.pdf`.
- `list_threads_in_room` and `get_space_hierarchy` take their page token as `from`, so all threads and rooms can be read.
- A long `send_tts_voice_message` no longer holds up other requests while the speech is encoded.
- The last traces are exported when the server stops.

### Changed

- The first call after a token refresh is faster.
- The rate limiter forgets tokens that are no longer used.

## [0.11.0] - 2026-12-23

Initial public release. The entries below are for installations that ran an earlier build.

### Before you upgrade

- With two proxies in front of the server, set `MATRIX_MCP_TRUSTED_PROXY_HOPS=2`. The default is now 1 instead of 2.
- If a client sends an `Origin` other than your `MATRIX_MCP_RESOURCE_URL` or loopback, set `MATRIX_MCP_ALLOWED_ORIGINS` to every allowed origin. Others now get 403 when it is unset too.
- If you use `send_tts_voice_message` without always naming the voice, language and exaggeration, set `MATRIX_MCP_TTS_VOICE`, `MATRIX_MCP_TTS_LANGUAGE` and `MATRIX_MCP_TTS_EXAGGERATION`. The defaults are now `default`, `en` and `0.5`.
- Make sure `MATRIX_MCP_AUTHORIZATION_SERVER` equals the `issuer` in the MAS metadata exactly, including a trailing slash. `/setup` refuses a sign-in that names another issuer.
- If the server uses `HTTPS_PROXY`, allow it direct outbound HTTPS as well. Tools that fetch a URL now ignore the proxy.
- Clients have to open a new MCP session once after the update.

### Security

- matrix-sdk 0.20.1 fixes six vulnerabilities. Among others, a malicious homeserver could get its own keys trusted when you enter your recovery key, or hide that a room you create is encrypted.
- Images, files, video, audio and voice messages sent to encrypted rooms are encrypted before the upload. Before, the homeserver could read them.
- An MCP session id works only for the account that opened the session.
- A `/setup` sign-in finishes only in the browser that started it, and many anonymous requests can no longer block `/setup`.
- Fetching a URL checks the address it connects to, so a host name cannot switch to a private address after the first check.
- `set_account_data` refuses `app.matrix_mcp.channel`, the list of senders allowed on `/channel`. Set it with a Matrix client.
- Injection markers in message bodies are escaped in any letter case.
- Request bodies are limited to 2 MiB on every route.

### Fixed

- `message_edit` refuses images, files, audio and video. Before, the edit replaced them with text.
- `read_thread` returns `end_token` when a thread has more events, and takes it as `from`.
- `get_user_receipts` and `get_event_receipts` include receipts from clients that support threads.
- Pinning or unpinning keeps pins that were set moments before.
- `request_room_keys` returns `backup_requested: false` without a key backup, and an error when the download fails. Before, a missing backup was reported as success and a failed download as a missing backup.
- `admin_set_power_level` no longer tells the model that -1 resets a user to the room default. It sets the level to -1.
- `search_messages` tells the model that encrypted messages are not searchable, and `read_reactions` when an empty list means that nobody reacted.
- The background sync no longer shows you as online or overwrites `set_presence`.
- The first call of a new account or device waits up to 30 seconds for the first sync instead of returning an empty room list.
- `MATRIX_MCP_TTS_BASE_URL` can be an `http://` URL or a private address.
- A token refresh while `send_tts_voice_message` generates the speech no longer makes other tool calls fail. The tool then asks for another try.
- Tools that take a URL send one GET instead of a HEAD and a GET, so hosts that answer HEAD differently work.
- Write tools no longer ask the homeserver for the audit room on every call. A new `set_audit_room` takes effect with the next sync.
- A `/channel` session is told when older missed messages in a room were left out.
- Clients that send `server/discover` before `initialize` use one slot of the `initialize` limit per connect instead of two.
- On SIGTERM, running requests get up to 8 seconds to finish instead of being cut off.
