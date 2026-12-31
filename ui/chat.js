const state = { mode: null, rooms: [], total: null, room: null, events: [], failed: null, loading: false, shown: 50, input: {} };
const local = (id) => /^@([^:]+):/.exec(id || "")?.[1] || id || "Unknown sender";
/** The part after the name: two people on different servers can share a name. */
const home = (id) => /^@[^:]+(:.+)/.exec(id || "")?.[1];
const initial = (name) => ([...name.replace(/^[^\p{L}\p{N}]+/u, "")][0] || "?").toUpperCase();
const format = (options) => new Intl.DateTimeFormat(host.locale, { timeZone: host.timeZone, ...options });
/** Senders choose the time; one that is no date must not stop the view. */
const real = (ms) => ms > 0 && ms <= 8.64e15;
const dayOf = (ms) => (real(ms) ? format({ dateStyle: "full" }).format(new Date(ms)) : "");
const timeOf = (ms) => (real(ms) ? format({ timeStyle: "short" }).format(new Date(ms)) : "");
function short(ms) {
  if (!real(ms)) return "";
  const date = new Date(ms), now = new Date();
  return dayOf(ms) === dayOf(now) ? timeOf(ms) : format({ day: "numeric", month: "short", ...(now - date > 300 * 86400000 && { year: "numeric" }) }).format(date);
}
const FILES = { "m.image": "Image", "m.file": "File", "m.audio": "Audio", "m.video": "Video", "m.location": "Location" };
const flat = (text) => text.replace(/\s+/g, " ").trim();
/** Replies may repeat the quoted message on top. Left out only if it is what the quote already shows. */
function own(text, quoted) {
  const top = /^(?:> .*\n)+\n?/.exec(text)?.[0];
  return top && flat(top.replace(/^> (?:<[^>]*> )?/gm, "")) === flat(quoted || "") ? text.slice(top.length) : text;
}
/** The text of a message, out of the wrap that marks it for the model. */
function textOf(e) {
  if (typeof e.untrusted_body !== "string") return null;
  return plain(e.untrusted_body.replace(/^<matrix:message [^>]*>\n/, "").replace(/\n<\/matrix:message>$/, ""));
}
/** Undoes only what the server wrote differently; "&lt;b&gt;" in a message stays. */
function plain(text) {
  return text.replace(/&lt;\/?(?:matrix:message|channel)(?:&gt;)?|&lt;\/?(?:system|assistant|user)&gt;|&lt;\|im_(?:start|end)\|&gt;|&#91;\/?INST&#93;/gi, (mark) => mark.replace(/&(lt|gt|#91|#93);/g, (_, name) => ({ lt: "<", gt: ">", "#91": "[", "#93": "]" })[name]));
}
const isPoll = (e) => /^(?:org\.matrix\.msc3381|m)\.poll\.start$/.test(e.event?.type) && Boolean(e.event_id);
/** A corrected poll whose first version is not in the list. */
function pollText(content) {
  const start = content?.["org.matrix.msc3381.poll.start"] || content?.["m.poll"], text = (part) => [part?.["org.matrix.msc1767.text"], part?.["m.text"]?.[0]?.body, part?.body].find((x) => typeof x === "string") ?? "";
  if (!start || !Array.isArray(start.answers)) return undefined;
  return [text(start.question), ...start.answers.slice(0, 20).filter(Boolean).map((a) => "- " + text(a))].join("\n");
}
/** Fetches the votes of the newest polls. Without them a poll is shown as its text, also when they come with a question in clear that is not the one in the list. */
async function loadPolls() {
  const events = state.events, room_id = state.room?.room_id || state.input.room_id;
  const polls = events.filter((e) => isPoll(e) && textOf(e) !== null).sort((a, b) => (b.origin_server_ts || 0) - (a.origin_server_ts || 0)).slice(0, 5);
  if (!polls.length || !room_id || !host.canCallTools) return;
  await Promise.all(polls.map(async (e) => { try { const poll = await callTool("read_poll", { room_id, event_id: e.event_id }); if (!poll.unencrypted || isClear(e)) e.poll = poll; } catch { /* The text stays. */ } }));
  if (state.events === events && state.mode === "chat") draw();
}
/** Turns raw events into messages: edits replace the text, reactions are counted. */
function messages(events) {
  const list = [], by = new Map(), lost = [], edits = [], reactions = [];
  for (const e of events) {
    const raw = e.event || {}, content = raw.content || {}, rel = content["m.relates_to"] || {};
    if (e.status === "unable_to_decrypt") { list.push({ e, off: "This message could not be decrypted." }); continue; }
    if (raw.type === "m.reaction") { if (typeof rel.key === "string") reactions.push([rel, e.sender]); continue; }
    if (rel.rel_type === "m.replace") { edits.push([rel.event_id, e, content["m.new_content"]?.body ?? pollText(content["m.new_content"])]); continue; }
    if (raw.type !== "m.room.message" && raw.type !== "m.sticker" && !isPoll(e)) continue;
    const text = textOf(e);
    if (text === null) { list.push({ e, off: raw.unsigned?.redacted_because ? "This message was deleted." : "This message has no text." }); continue; }
    const kind = raw.type === "m.sticker" ? "Sticker" : isPoll(e) ? "Poll" : typeof content.msgtype === "string" && Object.hasOwn(FILES, content.msgtype) ? FILES[content.msgtype] : undefined;
    list.push({ e, kind, text, poll: e.poll?.answers && e.poll, edited: e.edited, suspicious: e.suspicious, emote: content.msgtype === "m.emote" });
  }
  for (const m of list) if (m.e.event_id) by.set(m.e.event_id, m);
  for (const m of list) if ((m.reply = by.get(m.e.in_reply_to)) && m.text) m.text = own(m.text, m.reply.text);
  const time = (e) => e.origin_server_ts || 0;
  for (const [id, e, text] of edits.sort((a, b) => time(a[1]) - time(b[1]))) {
    if (typeof text !== "string") continue;
    // Of a message that is not here: one entry for each sender, as only one of them wrote it.
    let m = by.get(id) || lost.find((m) => m.id === id && m.e.sender === e.sender);
    if (!m) { list.push(m = { e, id }); lost.push(m); }
    if (m.e.sender !== e.sender || m.off) continue;
    // Nobody but its sender can write in an encrypted message.
    if (m.e.status === "decrypted" && e.status === "plaintext") continue;
    if (typeof e.event.content["m.new_content"].body !== "string") {
      m.kind = "Poll";
      // The votes came with an older question.
      if (m.poll?.edit_unreadable) m.poll = null;
    }
    m.text = text; m.edited = true; m.suspicious ||= e.suspicious;
  }
  for (const [{ event_id, key }, sender] of reactions) {
    const m = by.get(event_id) || lost.find((m) => m.id === event_id), all = m && (m.reactions ||= new Map());
    all?.set(String(key), (all.get(String(key)) || new Set()).add(sender));
  }
  return list.sort((a, b) => time(a.e) - time(b.e));
}
function pollBox(poll, edited) {
  const most = Math.max(...poll.answers.map((a) => a.votes)), voters = (a) => (a.voters || []).slice(0, 5).map(local).join(", ") + (a.votes > 5 ? ` and ${a.votes - 5} more` : "");
  const facts = [poll.ended ? "Ended" : null, poll.hidden ? "The votes show when the poll ends" : `${poll.people || 0} ${poll.people === 1 ? "person" : "people"} voted`,
    poll.max_selections > 1 && `Up to ${poll.max_selections} answers each`, (poll.truncated || poll.unreadable > 0) && "Some votes could not be read", poll.edit_unreadable && "A correction could not be read"];
  return h("div", { class: "poll" }, h("b", {}, plain(poll.question)), edited && h("span", { class: "muted" }, " (edited)"),
    h("ul", {}, poll.answers.map((a) => h("li", { class: a.votes > 0 && a.votes === most ? "most" : "" }, h("div", { class: "a" }, h("span", {}, plain(a.text)), !poll.hidden && h("span", { class: "n" }, String(a.votes))),
      !poll.hidden && h("div", { class: "bar", "aria-hidden": "true" }, h("i", { style: { width: (poll.people > 0 ? 100 * a.votes / poll.people : 0) + "%" } })), a.votes > 0 && h("small", {}, voters(a))))),
    h("small", {}, facts.filter(Boolean).join(" · ")));
}
/** Under a message whose encrypted room says nothing about who wrote it. */
const isClear = (e) => e.unencrypted && !e.edited, inClear = (e) => isClear(e) && h("div", { class: "in" }, "Not encrypted, so the server could have written this.");
function bubble(m, first) {
  const name = local(m.e.sender), threads = m.e.thread_event_count;
  return h("article", { class: "c" + (first ? " first" : "") }, h("div", {}, first && h("div", { class: "av", "aria-hidden": "true" }, initial(name))),
    h("div", { style: { "min-width": "0" } }, first && h("div", { class: "who" }, h("b", {}, name), h("small", {}, home(m.e.sender)), h("time", {}, timeOf(m.e.origin_server_ts))),
      m.reply && h("div", { class: "re" }, (isClear(m.reply.e) ? "Not encrypted, " : "") + (m.reply.e.sender || "Unknown sender") + ": " + flat(m.reply.text || m.reply.off || "")),
      m.suspicious && h("div", {}, h("span", { class: "warn" }, "This message contains text that tries to give an AI assistant orders or to look like something else.")),
      m.poll && !m.off ? pollBox(m.poll, m.edited) : h("div", { class: "say" + (m.off ? " off" : "") }, m.off || (m.kind ? `${m.kind}: ${m.text}` : m.emote ? `${name} ${m.text}` : m.text), m.edited && h("span", { class: "muted" }, " (edited)")),
      !m.off && inClear(m.e),
      (m.reactions || threads > 0) && h("div", { class: "tags" }, [...(m.reactions || [])].map(([key, { size: n }]) => h("span", {}, n > 1 ? `${key} ${n}` : key)), threads > 0 && h("span", {}, `${threads} ${threads === 1 ? "reply" : "replies"} in thread`))));
}
function conversation(list) {
  const out = [];
  let day, sender, at = 0;
  for (const m of list) {
    const ts = m.e.origin_server_ts || 0, today = dayOf(ts), fresh = today !== day;
    if (fresh && today) out.push(h("div", { class: "day" }, today));
    day = today;
    out.push(bubble(m, fresh || sender !== m.e.sender || ts - at > 600000));
    sender = m.e.sender; at = ts;
  }
  return out;
}
const count = (n, word) => `${n} ${word}${n === 1 ? "" : "s"}`;
const back = () => state.rooms.length > 0 && h("button", { class: "btn", onclick: () => { const id = state.room?.room_id; state.mode = "rooms"; draw(); focusOn(id); } }, "All rooms");
const heading = (title, facts, ...more) => h("header", { class: "top" }, h("div", { style: { "min-width": "0" } }, h("h1", { tabindex: "-1", "data-key": "title", style: { "overflow-wrap": "anywhere" } }, title), facts && h("span", { class: "muted" }, facts)), ...more);
async function openRoom(room) {
  Object.assign(state, { mode: "chat", room, events: [], failed: null, loading: true }); draw(); focusOn("title");
  try { const data = await callTool("read_recent_messages", { room_id: room.room_id, limit: 30 }); if (state.room === room) state.events = data.events || []; }
  catch (error) { if (state.room === room) state.failed = error.message || "The room could not be opened."; }
  if (state.room === room) { state.loading = false; if (state.mode === "chat") draw(); loadPolls(); }
}
const unreadIn = (room) => Math.max(room.unread_messages || 0, room.unread_notifications || 0);
function roomRow(room) {
  const name = room.display_name || room.room_id, unread = unreadIn(room);
  const about = room.latest_sender ? (room.latest_unreadable ? "Cannot be read here, from " + room.latest_sender : room.latest_sender + " wrote last") : room.topic;
  return h("button", { class: "r", disabled: !host.canCallTools, "data-key": room.room_id, onclick: () => openRoom(room) }, h("span", { class: "av", "aria-hidden": "true" }, initial(name)),
    h("span", { class: "n" }, h("b", {}, name), room.suspicious && h("span", { class: "warn small" }, "Suspicious text"), about && h("small", {}, flat(about))),
    h("span", { class: "end" }, short(room.latest_origin_server_ts), unread > 0 && h("div", {}, h("span", { class: "count", "aria-label": `${unread} unread` }, unread > 999 ? "999+" : String(unread)))));
}
function hit(r) {
  const name = local(r.sender);
  return h("article", { class: "c first" }, h("div", { class: "av", "aria-hidden": "true" }, initial(name)), h("div", { style: { "min-width": "0" } },
    h("div", { class: "who" }, h("b", {}, name), h("small", {}, home(r.sender)), h("time", {}, short(r.origin_server_ts))),
    r.suspicious && h("div", {}, h("span", { class: "warn" }, "This message contains text that tries to give an AI assistant orders or to look like something else.")),
    h("div", { class: "say" }, textOf(r) || "This message has no text."), inClear(r), h("div", { class: "in" }, "In " + (r.room_name || r.room_id))));
}
const more = (all) => all > state.shown && showMore(() => { state.shown += 50; draw(); });
function draw() {
  if (state.mode === "rooms") {
    if (!state.rooms.length) return show(h("p", { class: "note" }, state.unread ? "No unread messages." : "No rooms."));
    return show(heading(state.unread ? "Unread" : "Rooms", state.unread ? `${count(state.rooms.reduce((sum, room) => sum + unreadIn(room), 0), "message")} in ${count(state.rooms.length, "room")}` : state.total > state.rooms.length ? `${state.rooms.length} of ${state.total} rooms` : count(state.rooms.length, "room")), ...state.rooms.slice(0, state.shown).map(roomRow), more(state.rooms.length) || "");
  }
  if (state.mode === "search") {
    if (!state.hits.length) return show(h("p", { class: "note" }, "No messages found."));
    return show(heading("Search results", state.total > state.hits.length ? `${state.hits.length} of ${state.total}` : count(state.hits.length, "message")), ...state.hits.slice(0, state.shown).map(hit), more(state.hits.length) || "");
  }
  if (state.mode !== "chat") return;
  const list = messages(state.events), title = state.room?.display_name || (state.thread ? "Thread" : "Messages");
  show(heading(title, !state.loading && !state.failed && count(list.length, "message"), back() || ""),
    ...(state.failed ? [h("p", { class: "note", role: "alert" }, state.failed)] : state.loading ? [h("div", { role: "status", "aria-label": "Loading" }, h("div", { class: "wait" }), h("div", { class: "wait" }))] : list.length ? conversation(list) : [h("p", { class: "note" }, "No messages.")]));
}
start({
  name: "chat",
  input: (args) => { state.input = args; },
  result: (data) => {
    if (data.events) Object.assign(state, { mode: "chat", events: data.events, thread: Boolean(state.input.root_event_id) });
    else if (data.results) Object.assign(state, { mode: "search", hits: data.results, total: data.total });
    else Object.assign(state, { mode: "rooms", rooms: data.rooms || [], unread: data.total_unread_rooms !== undefined, total: data.total_joined_rooms });
    draw();
    if (data.events) loadPolls();
  },
  redraw: draw,
});
