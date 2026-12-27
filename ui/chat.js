const state = { mode: null, rooms: [], total: null, room: null, events: [], failed: null, loading: false, shown: 50, input: {} };
const local = (id) => /^@([^:]+):/.exec(id || "")?.[1] || id || "Unknown sender";
const initial = (name) => ([...name.replace(/^[^\p{L}\p{N}]+/u, "")][0] || "?").toUpperCase();
const format = (options) => new Intl.DateTimeFormat(host.locale, { timeZone: host.timeZone, ...options });
const dayOf = (ms) => (ms ? format({ dateStyle: "full" }).format(new Date(ms)) : "");
const timeOf = (ms) => (ms ? format({ timeStyle: "short" }).format(new Date(ms)) : "");
function short(ms) {
  if (!ms) return "";
  const date = new Date(ms), now = new Date();
  return dayOf(ms) === dayOf(now) ? timeOf(ms) : format({ day: "numeric", month: "short", ...(now - date > 300 * 86400000 && { year: "numeric" }) }).format(date);
}
const FILES = { "m.image": "Image", "m.file": "File", "m.audio": "Audio", "m.video": "Video", "m.location": "Location" };
/** Reply fallbacks repeat the quoted message at the top of the text. */
const own = (text, reply) => (reply ? text.replace(/^(> .*\n)+\n?/, "") : text);
/** Turns raw events into messages: edits replace the text, reactions are counted. */
function messages(events) {
  const list = [], by = new Map(), edits = [], reactions = [];
  for (const e of events) {
    const raw = e.event || {}, content = raw.content || {}, rel = content["m.relates_to"] || {};
    if (e.status === "unable_to_decrypt") { list.push({ e, off: "This message could not be decrypted." }); continue; }
    if (raw.type === "m.reaction") { if (rel.key) reactions.push(rel); continue; }
    if (rel.rel_type === "m.replace") { edits.push([rel.event_id, e.sender, content["m.new_content"]?.body, e.origin_server_ts || 0]); continue; }
    if (raw.type !== "m.room.message" && raw.type !== "m.sticker") continue;
    if (typeof content.body !== "string") { list.push({ e, off: "This message was deleted." }); continue; }
    const kind = raw.type === "m.sticker" ? "Sticker" : FILES[content.msgtype];
    list.push({ e, kind, text: own(content.body, e.in_reply_to), emote: content.msgtype === "m.emote" });
  }
  list.sort((a, b) => (a.e.origin_server_ts || 0) - (b.e.origin_server_ts || 0));
  for (const m of list) if (m.e.event_id) by.set(m.e.event_id, m);
  for (const [id, sender, text] of edits.sort((a, b) => a[3] - b[3])) {
    const m = by.get(id);
    if (m && m.e.sender === sender && typeof text === "string") { m.text = text; m.edited = true; }
  }
  for (const { event_id, key } of reactions) {
    const m = by.get(event_id);
    if (m) { m.reactions ||= new Map(); m.reactions.set(String(key), (m.reactions.get(String(key)) || 0) + 1); }
  }
  for (const m of list) if (m.e.in_reply_to) m.reply = by.get(m.e.in_reply_to);
  return list;
}
function bubble(m, first) {
  const name = local(m.e.sender), threads = m.e.thread_event_count;
  return h("article", { class: "c" + (first ? " first" : "") }, h("div", {}, first && h("div", { class: "av", "aria-hidden": "true" }, initial(name))),
    h("div", { style: { "min-width": "0" } }, first && h("div", { class: "who" }, h("b", { title: m.e.sender }, name), h("time", {}, timeOf(m.e.origin_server_ts))),
      m.reply && h("div", { class: "re" }, local(m.reply.e.sender) + ": " + (m.reply.text || m.reply.off || "").replace(/\s+/g, " ")),
      m.e.suspicious && h("div", {}, h("span", { class: "warn" }, "This message contains text that tries to give an AI assistant orders.")),
      h("div", { class: "say" + (m.off ? " off" : "") }, m.off || (m.kind ? `${m.kind}: ${m.text}` : m.emote ? `${name} ${m.text}` : m.text), m.edited && h("span", { class: "muted" }, " (edited)")),
      (m.reactions || threads > 0) && h("div", { class: "tags" }, [...(m.reactions || [])].map(([key, n]) => h("span", {}, n > 1 ? `${key} ${n}` : key)), threads > 0 && h("span", {}, `${threads} ${threads === 1 ? "reply" : "replies"} in thread`))));
}
function conversation(list) {
  const out = [];
  let day, sender, at = 0;
  for (const m of list) {
    const ts = m.e.origin_server_ts || 0, today = dayOf(ts), fresh = today !== day;
    if (fresh) out.push(h("div", { class: "day" }, (day = today)));
    out.push(bubble(m, fresh || sender !== m.e.sender || ts - at > 600000));
    sender = m.e.sender; at = ts;
  }
  return out;
}
const count = (n, word) => `${n} ${word}${n === 1 ? "" : "s"}`;
const back = () => state.rooms.length > 0 && h("button", { class: "btn", onclick: () => { const id = state.room?.room_id; state.mode = "rooms"; draw(); app.querySelector(`[data-key="${CSS.escape(id || "")}"]`)?.focus(); } }, "All rooms");
const heading = (title, facts, ...more) => h("header", { class: "top" }, h("div", { style: { "min-width": "0" } }, h("h1", { style: { "overflow-wrap": "anywhere" } }, title), facts && h("span", { class: "muted" }, facts)), ...more);
async function openRoom(room) {
  Object.assign(state, { mode: "chat", room, events: [], failed: null, loading: true }); draw();
  try { const data = await callTool("read_recent_messages", { room_id: room.room_id, limit: 30 }); if (state.room === room) state.events = data.events || []; }
  catch (error) { if (state.room === room) state.failed = error.message || "The room could not be opened."; }
  if (state.room === room) { state.loading = false; if (state.mode === "chat") draw(); }
}
function roomRow(room) {
  const name = room.display_name || room.room_id, unread = room.unread_messages ?? room.unread_notifications ?? 0;
  const about = room.latest_sender ? local(room.latest_sender) + " wrote last" : room.topic;
  return h("button", { class: "r", disabled: !host.canCallTools, "data-key": room.room_id, onclick: () => openRoom(room) }, h("span", { class: "av", "aria-hidden": "true" }, initial(name)),
    h("span", { class: "n" }, h("b", {}, name), about && h("small", {}, about.replace(/\s+/g, " "))),
    h("span", { class: "end" }, short(room.latest_origin_server_ts), unread > 0 && h("div", {}, h("span", { class: "count", "aria-label": `${unread} unread` }, unread > 999 ? "999+" : String(unread)))));
}
function hit(r) {
  const name = local(r.sender);
  return h("article", { class: "c first" }, h("div", { class: "av", "aria-hidden": "true" }, initial(name)), h("div", { style: { "min-width": "0" } },
    h("div", { class: "who" }, h("b", { title: r.sender }, name), h("time", {}, short(r.origin_server_ts))),
    r.suspicious && h("div", {}, h("span", { class: "warn" }, "This message contains text that tries to give an AI assistant orders.")),
    h("div", { class: "say" }, r.body || "This message has no text.")));
}
const more = (all) => all > state.shown && h("p", { style: { "text-align": "center" } }, h("button", { class: "btn", onclick: () => { state.shown += 50; draw(); } }, "Show more"));
function draw() {
  if (state.mode === "rooms") {
    if (!state.rooms.length) return show(h("p", { class: "note" }, state.unread ? "No unread messages." : "No rooms."));
    return show(heading(state.unread ? "Unread" : "Rooms", state.unread ? `${count(state.total, "message")} in ${count(state.rooms.length, "room")}` : count(state.rooms.length, "room")), ...state.rooms.slice(0, state.shown).map(roomRow), more(state.rooms.length) || "");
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
    else Object.assign(state, { mode: "rooms", rooms: data.rooms || [], unread: data.total_unread_rooms !== undefined, total: data.total_unread_messages });
    draw();
  },
  redraw: draw,
});
