# Changelog

All notable changes to matrix-mcp. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

---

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
