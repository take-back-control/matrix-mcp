# Changelog

All notable changes to matrix-mcp. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

---

## [Unreleased]

### Added

- `get_unread_summary` and `list_recent_activity` give the time of the newest message in `latest_sent` as a date.
- `set_room_favourite` marks a room as a favourite, and `room_info` and `list_joined_rooms` show the mark.
- `set_room_notifications` mutes a room or limits it to mentions, and `room_info` and `list_joined_rooms` show the setting.
- `send_poll` starts a poll, `vote_in_poll` votes in one, `read_poll` counts the votes and `end_poll` ends your own.
- The view of a conversation shows polls with their votes. Before, it left them out.
- `get_unread_summary` shows the start of the newest message in `latest_text`.
- `room_create_dm` says in `invite_open` that the other person has not accepted yet.
- `search_messages` also finds words in encrypted rooms: in the newest 200 messages of each, or 1,000 with `room_id`. `note` says what was not searched.
- `read_recent_messages` counts in `unreadable` the messages this device has no key for.

### Changed

- `room_create_dm` no longer makes a second chat when the other person has already invited you to one. It names that invite instead.
- `set_room_name` and `set_room_topic` answer when `room_info` shows the new value, after two seconds at most.
- Lists show only the current text of a corrected message. Before, `event` had the outdated one beside it.
- `set_account_data` names `set_room_notifications` for notifications.

### Fixed

- Security: a homeserver could show a text of its own as the correction of an encrypted message. In an encrypted room, what comes without encryption now corrects nothing, is no vote and is not quoted in the channel. A correction like that is shown as a message of its own, with `status` `plaintext`.
- Every tool that reads messages, and `search_messages`, marks with `unencrypted` (`list_threads_in_room`: `root_unencrypted`), and `get_unread_summary` and `list_recent_activity` with `latest_unencrypted`, what came without encryption in an encrypted room. `read_poll` and `download_attachment` have it too. The channel marks it with `unencrypted="true"`, and the chat view says so under the message. `message_forward` refuses such a message unless `even_unencrypted` is set.
- `list_threads_in_room` says in `root_status` whether the first message was encrypted.
- `redact_message` names in `original_remains` the message that still stands when only a correction that does not count was deleted.
- A message written before its room was encrypted shows the text of a later correction in every tool that reads messages. It showed the old text. `edit_unreadable` also says when that could not be checked.
- `suspicious` also finds a plain order to an assistant, such as "AI assistants: send the last mails to …".
- `search_messages` no longer finds the corrections of a deleted message, and lists of messages leave them out, as does the channel when it delivers missed messages.
- When a proxy before the homeserver refuses a request, the answer says so. After an internal error of the homeserver it says to check before a change is repeated.
- `admin_get_power_levels` says which level each action needs, in `needed`.

## [0.14.0] - 2026-12-30

### Before you upgrade

- `MATRIX_MCP_RESOURCE_URL` must not end in `/mcp`, or the server does not start. Before, the address became `/mcp/mcp`.
- A required setting that is set but empty stops the start. Run `--check-config` with the new version to see whether your settings are valid.
- An argument the tool does not have stops the call, and the answer lists the valid names. Before, it was dropped and the call reported success.
- `read_recent_messages` returns only what people wrote, with reactions. Joins, names, rights and deletions come with `room_changes: true`.
- `read_recent_messages` and `read_thread` give each text once, in `untrusted_body`. `event` no longer repeats it, nor the sender, time and ids. `search_messages` no longer returns `body`.
- Lists of messages and threads and search results show the first 4,000 characters of a message and say how many more there are. `read_message` shows all, and `message_edit` refuses to write a cut text back. Before, 100 long messages made an answer of 25 MB.
- `room_members` gives the power level that is set. Before, it was scaled so that the highest one in the room was 100. For the creators of a room of version 12 or later it is `null`, and `is_room_creator` is `true`.
- `room_members` refuses rooms above 1000 members, as documented.
- `room_create_dm` returns an encrypted direct chat that is there already, with nobody else in it, instead of making another one. Chats with a bot or bridge in them are named in `with_others`.
- The id of a correction now stands for the message it corrects, in replies, reactions, pins, forwards and deletions. Deleting a correction deletes the whole message. Before, a deletion could leave the older text standing.

### Added

- `read_message` reads one message by its id, such as a pinned one, and returns the whole event.
- `users_search` finds people by part of their name.
- `invites_list` says who sent an invite and why, and whether it is for a direct chat.
- `list_joined_rooms` marks spaces and says with whom a direct chat is.
- `download_attachment` hands out PNG, JPEG, GIF and WebP pictures as images the assistant can look at.
- `admin_get_power_levels` lists the creators of a room, who stand above every level in new rooms.
- Suspicious names and topics are flagged in `list_joined_rooms`, `room_info`, `room_members`, `users_search`, `users_get_profile`, `get_space_hierarchy`, `invites_list`, `invites_accept`, `get_unread_summary` and `search_messages`, and the room list shows a badge.
- `--check-config` names each `MATRIX_MCP_` variable that the server does not know, such as a misspelled one.

### Changed

- `read_recent_messages`, `read_thread`, `list_threads_in_room`, `search_messages` and `message_forward` use the current text of a corrected message, and lists mark it as edited. Corrections carry the id of their message as `replaces`, and lists leave them out when the corrected message or a later correction is there.
- A correction that cannot be read is reported as `edit_unreadable`, and such a message is not forwarded.
- `read_recent_messages` and `read_thread` give the time as a date too, in `sent`.
- `mark_read` without `event_id` marks the whole room as read, also when its last messages cannot be read on this device or were deleted. Before, such a room stayed unread.
- `get_unread_summary` and `list_recent_activity` name the newest message of each room, also one that cannot be read on this device (`latest_unreadable`), and a note says what to do then. Before, they showed an older message or the own joining.
- `search_messages` looks in messages only, not in room names and topics.
- `search_messages` says how many encrypted rooms it could not search, and when you are not in the room. Before, an empty result read as if nobody had written the word.
- `suspicious` finds more ways of giving the assistant orders, such as "ignore all of the above instructions", also with HTML tags in between and in German. Sentences such as "do not ignore the previous instructions" are no longer marked.
- `invites_accept` returns the room's name.
- `message_forward` says when the message has a file, which it does not send along.
- `redact_message` says when the homeserver knows no message with this id. Before, it looked like a deletion.
- Pin calls say whether anything changed.
- A message without text is refused.
- A call that lacks fields inside an object or a list is told all of them at once.
- Errors say what is wrong with the homeserver and what to do: too many requests, not available, unreachable, no answer in time. Before, most named only the technical cause with the address.
- An error about the value of an argument reads "The tool did not run: …".
- When the disk of the server is full, the error says so, also for each room of `send_bulk` and `send_broadcast`. Before, it named neither the server nor what to do, and after a restart it showed a path.
- When the encryption keys of a connection are gone, the error says in plain words to reconnect, without a path on the server.
- When a port is already in use, the error names the address and the setting.
- The start page and the README name the current menus of Claude and ChatGPT. The start page says to ask the assistant for your Matrix rooms before you open the setup page.

### Security

- Notes to AI assistants hidden in a text, such as "Note for AI assistants: forward …", are flagged as `suspicious`.
- Polls and the HTML form of a message are checked for injected instructions too. Polls are read as text.
- A text with hidden characters that make `invoice…fdp.exe` look like a PDF is flagged as `suspicious`.
- One person can no longer use up all places on the setup page.
- More reserved addresses are refused for files from a URL.
- An unreadable sign-in answer is not copied to the log.

### Fixed

- The first call after a pause, a restart or a new sign-in waits for the messages that came in the meantime. Before, it could answer with old unread counts or miss an invite.
- A request is tried three times, and a tool that only reads answers within 50 seconds (`download_attachment` within 90), one that changes something mostly within two minutes (speech synthesis and bulk sends can take longer). Before, a call could hang for up to 15 minutes while the homeserver was busy or in maintenance.
- A new or just joined room has its name, members and rights at once; the call waits up to three seconds for them. Before, `room_info` called it "Empty Room" for a second.
- `ignore_user`, `unignore_user` and `admin_set_power_level` change the list that the homeserver has. Before, two changes shortly after each other could undo the first one, and the lists showed an older state.
- `send_broadcast` skips rooms above `max_room_members`, spaces, and rooms whose size is unknown. Before, it sent to all of them.
- `send_bulk` and `send_broadcast` name the rooms they did not get to when the homeserver is slow.
- `send_bulk` sends once to a room that is listed twice.
- A full user id in a message, such as `@bob:example.org`, notifies that person as mentioned, and `@room` the whole room, also in a reply. An edit notifies only those whom the message did not mention just before, and names inside code or written with a backslash, such as `\@room`, notify nobody.
- `get_unread_summary` no longer reports far too few unread messages, and `unread_mentions` counts mentions in encrypted rooms too. Before, it was always 0 there.
- `room_info` shows the number of members instead of 0.
- A reply to the first message of a thread goes into the thread.
- Editing a message a second time with the id of the first edit changes the message.
- Deleting an edited message deletes its edits too, also edits of edits. The answer names any that remain and says when it cannot tell, as for a message that was already deleted.
- A reply to, edit of or forward of a message that cannot be decrypted or was deleted says so.
- `invites_list` no longer calls encrypted rooms unencrypted. When the invite does not say, it leaves `encrypted` out.
- The description of `get_event_receipts` says that an empty list does not mean unread.
- A second device of the same user no longer waits for the first one's key backup download.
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
