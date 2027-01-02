function setText(id, value) {
    document.getElementById(id).textContent = value ?? '-';
}

// Fills a scrolling pane whose newest line is its last, and keeps that line in view -- unless the
// reader has scrolled up, which is left alone.
function setPane(id, value) {
    const pane = document.getElementById(id);
    const at_end = pane.scrollHeight - pane.scrollTop - pane.clientHeight < 24;
    setText(id, value);
    if (at_end) pane.scrollTop = pane.scrollHeight;
}

function setConnection(ok, text) {
    document.getElementById('connection').className = 'badge ' + (ok ? 'on' : 'off');
    setText('connection-text', text);
}

const MQTT_TEXT = {
    connected: 'MQTT connected',
    disconnected: 'MQTT disconnected',
    not_configured: 'MQTT not configured'
};

function flapClockText(clock, records) {
    if (clock.synced_at) return `synchronised at ${clock.synced_at}`;
    if (clock.key_proven) return 'synchronisation pending';
    // such a flap does not send the reports the key of its clock is learnt from
    if (records) return 'not set by the hub for a flap using records';
    return 'waiting for enough hourly clock reports (up to 9 hours)';
}

// key.ready already means key.session matches the flap's current one (flap_command_key_ready).
// capture (capture.h) is the *deeper* key, reaching past this one (needed for the curfew): it
// only ever arms once this key is ready (bridge_tick), so its progress belongs on this same line.
function commandKeyText(key, session, capture, listening) {
    if (!key) return 'none: needed by some flaps, see Listening mode';
    if (!key.ready) {
        const now = session ? session.id : 'unknown';
        return `out of sync: captured for session ${key.session}, flap now on ${now} — capture it again`;
    }
    if (!listening) return 'ready';
    if (capture.armed) return `ready, capturing the curfew key: ${capture.frames.length} kept (3 needed)`;
    if (capture.frames.length) return 'ready, curfew key capture done';
    return 'ready';
}

// Buttons telling where a pet is, when it did not use the flap.
function positionForm(pet) {
    const button = (name, label) => element('button', {type: 'submit', name, value: pet.slot,
        className: 'btn btn-light btn-small' + (pet.location === name ? ' active' : '')}, label);
    return element('form', {method: 'POST', action: '/location'},
        button('inside', 'Inside'), button('outside', 'Outside'));
}

const ACCESS_NAMES = ['Unlocked', 'Indoor only', 'Keep Out', 'Locked'];

// The list changing what a flap using records lets a pet do, showing its current access.
function accessForm(pet, ready) {
    const known = pet.access !== null;
    const select = element('select', {name: 'access', required: true, disabled: !known || !ready},
        ...ACCESS_NAMES.map(name => element('option', {selected: pet.access === name}, name)));
    const button = element('button', {type: 'submit', name: 'pet', value: pet.slot, disabled: !known || !ready,
        className: 'btn btn-light btn-small'}, 'Set');
    button.dataset.pet = pet.name;
    const remove = element('button', {type: 'submit', name: 'remove', value: pet.slot, disabled: !known || !ready,
        className: 'btn btn-light btn-small', title: 'Remove the chip from the memory of the flap'}, 'Remove');
    remove.dataset.pet = pet.name;
    return element('form', {method: 'POST', action: '/command',
        title: known ? '' : 'The flap has not told where it keeps this chip'}, select, button, remove);
}

// The name of a pet, in a field changing it.
function nameForm(pet) {
    const button = element('button', {type: 'submit', className: 'btn btn-light btn-small'}, 'Save');
    button.dataset.pet = pet.name;
    return element('form', {method: 'POST', action: '/pets'},
        element('input', {type: 'hidden', name: 'slot', value: pet.slot}),
        element('input', {name: 'name', defaultValue: pet.name, maxLength: 31,
            title: 'Name of the pet; save it empty to forget the pet'}),
        button);
}

function petRow(pet, key) {
    const cell = (...content) => element('td', {}, ...content);
    const name = cell(nameForm(pet));
    if (pet.chip) name.append(element('div', {className: 'muted chip'}, `chip ${pet.chip}`));
    const row = element('tr', {}, name, cell(pet.location), cell(positionForm(pet)));
    if (key) row.append(cell(element('strong', {}, pet.access ?? 'unknown')), cell(accessForm(pet, key.ready)));
    return row;
}

// One row per pet: its position and, for a flap using records, its access, each followed
// by the controls changing it.
function petTable(pets, key) {
    const title = (text, colSpan = 1) => element('th', {colSpan}, text);
    const titles = element('tr', {}, title('Pet'), title('Position', 2));
    if (key) titles.append(title('Access', 2));
    return element('table', {className: 'pets'}, element('thead', {}, titles),
        element('tbody', {}, ...pets.map(pet => petRow(pet, key))));
}

let shownPets = '';

// Rebuilt only on a change, so that a button is not replaced while being pressed.
function showPets(s) {
    const list = document.getElementById('pets');
    setText('pets-summary', s.pets.length ? `· ${s.pets.length} pet${s.pets.length === 1 ? '' : 's'}` : '');
    const content = JSON.stringify([s.pets, s.command_key]);
    if (content === shownPets || list.contains(document.activeElement)) return;
    shownPets = content;
    if (s.pets.length) list.replaceChildren(petTable(s.pets, s.command_key));
    else list.textContent = 'No pet yet: they show up once the flap tells about them';
}

let shownTimes;     // the curfew times (register flap) last put in their fields
let shownMemory;    // the curfew memory (records flap) last put in its fields, see showCurfewMemory
let curfewMemoryReadOnce = false;    // one read fetched without being asked, see showCurfewMemory
let curfewMemoryUnknown = [0, 1, 2, 3];    // windows never fully read, as of the last status

// The curfew of a flap keeping its own, in registers: one window, written as soon as saved.
// A flap using records has its own card, showCurfewMemory: see showControls.
function showCurfew(s, ready) {
    document.getElementById('curfew-controls').hidden = !!s.command_key;
    if (s.command_key) return;
    const {enabled, lock_at, unlock_at, flap} = s.curfew;
    // a window with the same time twice is never in: shown as empty
    const w = lock_at !== unlock_at ? {lock_at, unlock_at} : null;
    const form = document.getElementById('curfew-controls');
    // only on a change, so that times not yet saved are kept
    if (shownTimes !== JSON.stringify(w)) {
        shownTimes = JSON.stringify(w);
        form.elements.lock_at.value = w ? w.lock_at : '';
        form.elements.unlock_at.value = w ? w.unlock_at : '';
    }
    const button = document.getElementById('curfew-button');
    button.disabled = !ready && !enabled;
    button.value = enabled ? 'off' : 'on';
    button.textContent = enabled ? 'Disable curfew and unlock' : 'Enable curfew';
    button.classList.toggle('active', enabled);
    setText('curfew-state', enabled ? 'on' : 'off');
    setText('curfew-summary', `· ${enabled ? 'on' : 'off'}`);
    setText('curfew-note', `The flap keeps its own curfew: saving writes these times into it${
        flap ? ` (it has ${flap.lock_at} to ${flap.unlock_at})` : ''}.`);
    document.getElementById('curfew-note').hidden = false;
}

// <input type=time> needs a zero-padded hour too, or the browser drops the value.
const timeValue = t => t
    ? `${String(t.hour).padStart(2, '0')}:${String(t.minute).padStart(2, '0')}` : '';

// The curfew of a flap using records, read and written directly in its own memory
// (rec_read_curfew, rec_build_curfew): the table is both the display of the last reading and
// the form of what to write. verified[i] (curfew_write.verified) is whether window i would be
// written with the flap's real keystream rather than a guess past byte 24 -- see
// rec_curfew_entry_verified: a guessed window may be rejected, or applied with a wrong real
// time, by the flap.
function showCurfewMemory(s) {
    const form = document.getElementById('curfew-memory-controls');
    form.hidden = !s.command_key;
    document.getElementById('curfew-memory-note').hidden = !s.command_key;
    if (!s.command_key) return;
    const windows = s.curfew_memory ?? [null, null, null, null];
    // a window not fully read (reach < 9, "on" null) is shown blank/off here: writing now would
    // send that, which may not be the flap's real curfew -- see the write confirmation below
    curfewMemoryUnknown = windows.map((w, i) => (w?.on ?? null) === null ? i : -1).filter(i => i >= 0);
    // only on a change, so that times not yet written are kept
    if (shownMemory !== JSON.stringify(windows)) {
        shownMemory = JSON.stringify(windows);
        windows.forEach((w, i) => {
            form.elements[`ws${i}`].value = timeValue(w?.start);
            form.elements[`we${i}`].value = timeValue(w?.end);
            form.elements[`wo${i}`].checked = !!w?.on;
        });
    }
    const verified = s.curfew_write?.verified ?? [false, false, false, false];
    document.querySelectorAll('#curfew-memory-table tbody tr').forEach((row, i) => {
        row.lastElementChild.textContent = verified[i] ? 'verified' : 'guessed';
    });
    const ready = !!s.command_key.ready;
    document.getElementById('curfew-memory-read-button').disabled = !ready;
    document.getElementById('curfew-memory-write-button').disabled = !ready;
    setText('curfew-memory-status', s.curfew_write?.status ?? s.curfew_read_status ?? '');
    setText('curfew-memory-note',
        'Start, end and on are the flap\'s own curfew entries (type 0x12): read automatically once ' +
        'the key is ready, so editing one window keeps the others. A "guessed" window\'s real time is ' +
        'not known past byte 24 of the command: the flap may reject it, or apply a different time than ' +
        'the one typed in.');
    document.getElementById('curfew-memory-note').hidden = false;
    const used = windows.filter(w => w?.on !== null && w?.on !== undefined).length;
    setText('curfew-summary', `· ${used} window${used === 1 ? '' : 's'} read`);
    // fetched once, not a form submission: the table then fills in on its own at the next
    // status refresh, instead of starting blank and risking a write before it is read
    if (ready && !s.curfew_memory && !curfewMemoryReadOnce) {
        curfewMemoryReadOnce = true;
        fetch('/command', {method: 'POST', headers: {'Content-Type': 'application/x-www-form-urlencoded'},
            body: 'curfew_memory=read'});
    }
}

// Same rule the flap itself (and the official hub) enforces: no two "on" windows may overlap
// or coincide, wrapping at midnight (23:00-05:00 is 23:00-24:00 plus 00:00-05:00). Checked here
// too, against the rejection flap_write_curfew_memory would send back, so a mistake does not
// need a round trip to be caught. null if entries are fine, else why not.
function curfewOverlapError(form) {
    const minutes = hhmm => { const [h, m] = (hhmm || '0:00').split(':').map(Number); return h * 60 + m; };
    const on = [0, 1, 2, 3].map(i => form.elements[`wo${i}`].checked);
    const start = [0, 1, 2, 3].map(i => minutes(form.elements[`ws${i}`].value));
    const end = [0, 1, 2, 3].map(i => minutes(form.elements[`we${i}`].value));
    const ranges = i => end[i] > start[i] ? [[start[i], end[i]]] : [[start[i], 1440], [0, end[i]]];
    for (let i = 0; i < 4; i++) {
        if (!on[i]) continue;
        if (start[i] === end[i]) return `window ${i} cannot start and end at the same time`;
        for (let j = i + 1; j < 4; j++) {
            if (on[j] && ranges(i).some(([as, ae]) => ranges(j).some(([bs, be]) => as < be && bs < ae))) {
                return `windows ${i} and ${j} overlap or coincide`;
            }
        }
    }
    return null;
}

document.getElementById('curfew-memory-controls').addEventListener('submit', event => {
    if (event.submitter?.value !== 'write') return;
    const overlap = curfewOverlapError(event.target);
    if (overlap) {
        alert(`Cannot write: ${overlap}.`);
        event.preventDefault();
        return;
    }
    if (!curfewMemoryUnknown.length) return;
    const list = curfewMemoryUnknown.join(', ');
    if (!confirm(`Window${curfewMemoryUnknown.length > 1 ? 's' : ''} ${list} ${
            curfewMemoryUnknown.length > 1 ? 'were' : 'was'} never fully read: writing now sends ${
            curfewMemoryUnknown.length > 1 ? 'them' : 'it'} as the form currently shows (blank = off), ` +
            'which may not be the flap\'s real curfew. Continue anyway?')) {
        event.preventDefault();
    }
});

document.getElementById('curfew-table').addEventListener('click', event => {
    if (!event.target.classList.contains('clear')) return;
    event.target.closest('tr').querySelectorAll('input').forEach(input => { input.value = ''; });
});

let shownLock;    // the mode of the flap last put in the lock list

// The lock mode, and the list changing it.
function showLock(s, ready) {
    // during the curfew of the hub, the mode the flap is in too
    setText('lock-mode', s.lock_mode === s.flap_mode ? s.lock_mode : `${s.lock_mode} (${s.flap_mode})`);
    const form = document.getElementById('lock-controls');
    const list = form.elements.lock;
    // only on a change, so that a choice not yet sent is kept
    if (s.flap_mode !== shownLock) {
        shownLock = s.flap_mode;
        list.value = shownLock;
    }
    list.disabled = !ready;
    form.querySelector('button').disabled = !ready;
}

// The session of the flap, and the state of its register key where one is expected.
// Where each byte of the key comes from (origin, one letter per byte, see web_ui.c): s = learnt
// from the frames of the session, c = from the command key, d = from the deep key; a capital =
// not known yet, the command key or the deep key would give it.
const KEY_ORIGINS = { s: 'learnt from the frames of the session', c: 'from the command key',
                      d: 'from the deep key', C: 'not known yet, the command key gives it',
                      D: 'not known yet, the deep key gives it', '?': 'not used' };

function showSession(session, records) {
    const el = document.getElementById('session');
    if (!session) return setText('session', 'waiting for the flap');
    const state = session.verified ? 'key verified' : records ? '' : 'key not verified yet';
    const bytes = [];
    // the key from frame byte 4 on, two hex digits and one origin letter per byte
    for (let i = 0; i < session.key.length; i += 2) {
        const origin = session.origin?.[i / 2] ?? '?';
        const b = document.createElement('span');
        b.className = origin === '?' ? 'key-unused' : origin === origin.toUpperCase() ? 'key-missing key-' + origin.toLowerCase() : 'key-' + origin;
        b.title = KEY_ORIGINS[origin];
        b.textContent = session.key.slice(i, i + 2);
        bytes.push(b);
    }
    const key = document.createElement('span');
    key.className = 'key-bytes';
    key.append(...bytes.flatMap((b, i) => i ? [' ', b] : [b]));
    el.replaceChildren(`${session.id}${state ? ' - ' + state : ''}, key `, key);
}

// A flap using records only takes commands while the key of its session is known.
function showControls(s) {
    const ready = !s.command_key || s.command_key.ready;
    showLock(s, ready);
    showCurfew(s, ready);
    // key assignment
    document.getElementById('assign-controls').hidden = !s.session;
    document.getElementById('assign-button').disabled = s.key_assign_busy;
    setText('assign-state', s.key_assign ?? '');
    // only a flap using records tells its chips
    document.getElementById('chip-controls').hidden = !s.command_key;
    const reading = s.chip_reading === 'reading';
    document.getElementById('chips-button').disabled = !s.command_key?.ready || reading;
    setText('chips-state', reading ? 'reading, a few minutes' : s.chip_reading ?? 'read when the flap connects');
    document.getElementById('time-controls').hidden = !s.command_key;
    document.getElementById('clock-title').hidden = !s.command_key;
    document.getElementById('time-button').disabled = !s.command_key?.ready;
    document.getElementById('time-offset').disabled = !s.command_key?.ready;
    setText('time-state', s.time_set ?? 'sends what the other hub sends: UTC, no time zone');
    showCurfewMemory(s);
    const clock = s.record_clock;
    document.getElementById('clock-state').hidden = !clock;
    if (clock) {
        // a report reaches the hub a few seconds after the flap writes it: the flap then seems behind
        const late = -clock.offset_s;
        setText('clock-state', `Clock of the flap, in its latest report: ${clock.utc} UTC, `
            + (late >= 0 ? `${late} s before the hub heard it` : `${-late} s after the hub heard it`));
    }
}

function element(tag, attributes, ...children) {
    const node = Object.assign(document.createElement(tag), attributes);
    node.append(...children);
    return node;
}

// A chip that no pet has: a new one read from the flap, or that of a forgotten pet. Naming
// it adds the pet.
function chipRow(chip, label) {
    return element('form', {method: 'POST', action: '/pets', className: 'new-chip'},
        element('span', {}, `${label} ${chip}`),
        element('input', {type: 'hidden', name: 'chip', value: chip}),
        element('input', {name: 'name', placeholder: 'Pet name', required: true, maxLength: 31}),
        element('button', {type: 'submit', className: 'btn btn-light btn-small'}, 'Add this pet'));
}

const shownChips = {};

// Rebuilt only on a change, and never while a name is being typed.
function showChips(id, chips, label) {
    const list = document.getElementById(id);
    const content = JSON.stringify(chips);
    if (content === shownChips[id] || list.contains(document.activeElement)) return;
    shownChips[id] = content;
    list.replaceChildren(...chips.map(chip => chipRow(chip, label)));
}

// A passage of the flap, with a list telling its direction where the hub cannot read it.
function passageRow(passage) {
    const who = passage.pet ?? 'Unknown chip';
    const record = passage.record > 1 ? `, record ${passage.record}` : '';
    const direction = {in: 'came in', out: 'went out'}[passage.direction]
        ?? passage.direction ?? 'direction unknown';
    const row = element('div', {className: 'passage'},
        element('p', {},
            element('strong', {}, `${passage.time ?? '--:--:--'} ${who}`),
            ` - ${direction} `,
            element('span', {className: 'muted'},
                `(chip ${passage.chip_number ?? passage.chip}, code ${passage.code}${record})`)));
    // the direction bytes of other records mean nothing: only those of a pet calibrate them
    if (passage.slot && !passage.direction) {
        const option = (value, label) => element('option', {value}, label);
        row.append(element('form', {method: 'POST', action: '/passage'},
            element('input', {type: 'hidden', name: 'id', value: passage.id}),
            element('select', {name: 'action', required: true, ariaLabel: 'What the pet did'},
                element('option', {value: '', selected: true, disabled: true}, 'What did it do?'),
                option('out', 'It went out'), option('in', 'It came in'),
                option('not-out', 'It did not go out'), option('not-in', 'It did not come in')),
            element('button', {type: 'submit', className: 'btn btn-light btn-small'}, 'Set')));
    }
    return row;
}

let shownPassages = '';

// Rebuilt only on a change, and never while a direction is being told.
function showPassages(s) {
    const list = document.getElementById('passages');
    const content = JSON.stringify(s.passages);
    const chosen = [...list.querySelectorAll('select')].some(select => select.value);
    if (content === shownPassages || chosen || list.contains(document.activeElement)) return;
    shownPassages = content;
    if (s.passages.length) list.replaceChildren(...s.passages.map(passageRow));
    else list.textContent = 'Nothing since the hub started';
}

let listening = false;
let soon;    // the next refresh while a command is on its way

// One button posting a single field to /listen.
function listenButton(name, value, label, title) {
    return element('form', {method: 'POST', action: '/listen'},
        element('input', {type: 'hidden', name, value}),
        element('button', {type: 'submit', className: 'btn btn-light btn-small', title}, label));
}

let shownHeard = '';

// The radio address of this hub, and the addresses heard while listening.
function showHeard(s) {
    setText('hub-address', s.hub_address);
    setText('hub-address-note', s.hub_address_default ? '(built from the MAC of this chip)' : '(taken from another hub)');
    const reset = document.getElementById('hub-address-reset');
    reset.replaceChildren(...(s.hub_address_default ? [] : [listenButton('use', 'default', 'Build it again',
        'Back to the address built from the MAC of this chip')]));
    const content = JSON.stringify([s.heard, s.listen_filter, s.hub_address]);
    const list = document.getElementById('heard');
    if (content === shownHeard || list.contains(document.activeElement)) return;
    shownHeard = content;
    document.getElementById('listen-filter').hidden = !s.heard.some(p => p.role === 'hub');
    const filter = document.getElementById('listen-filter-list');
    filter.replaceChildren(element('option', {value: 'all', selected: !s.listen_filter}, 'all the hubs'),
        ...s.heard.filter(p => p.role === 'hub').map(p =>
            element('option', {value: p.address, selected: p.address === s.listen_filter}, p.address)));
    if (!s.heard.length) {
        list.textContent = s.listening ? 'Nothing heard yet' : 'Start listening to see the addresses heard';
        return;
    }
    const title = text => element('th', {}, text);
    const rows = s.heard.map(p => {
        const mine = p.address === s.hub_address;
        const actions = element('td', {});
        if (p.role === 'hub') {
            actions.append(listenButton('filter', p.address, 'Filter', 'Show only the frames of this hub'));
            if (!mine) actions.append(listenButton('use', p.address, 'Use this address',
                'Take this address, to take its flap over without pairing it'));
        }
        const row = element('tr', {}, element('td', {}, element('code', {}, p.address)),
            element('td', {}, mine ? `${p.role} (this hub)` : p.role), element('td', {}, String(p.frames)),
            element('td', {}, new Date(p.last * 1000).toLocaleTimeString()), actions);
        return row;
    });
    list.replaceChildren(element('table', {className: 'pets', id: 'heard-table'},
        element('thead', {}, element('tr', {}, title('Address'), title('Seen as'), title('Frames'), title('Last'), title(''))),
        element('tbody', {}, ...rows)));
}

// The last result of solving the curfew's deeper key (capture.h), if any: its progress now
// shows on the Command key line itself (commandKeyText), since one follows the other.
function showCapture(s) {
    const solved = document.getElementById('capture-solved');
    solved.hidden = !s.capture.solved;
    solved.textContent = s.capture.solved ?? '';
}

function showListening(s) {
    const on = s.listening;
    const button = document.getElementById('listen-button');
    setText('listen-state', on ? 'listening, nothing is sent to the flap' : 'off, this hub answers the flap');
    setText('debug-summary', on ? '· listening' : '');
    button.value = on ? 'off' : 'on';
    button.textContent = on ? 'Stop listening' : 'Start listening';
    button.disabled = false;
    // the log is the point of this mode: open it once, when the mode is first seen
    if (on && !listening) document.getElementById('debug').open = true;
    listening = on;
    showHeard(s);
    showCapture(s);
}

function showStatus(s) {
    setConnection(s.mqtt === 'connected', MQTT_TEXT[s.mqtt]);
    showListening(s);
    setText('firmware', s.firmware);
    setText('time', s.time ?? 'waiting for NTP');
    showSession(s.session, s.command_key);
    setText('flap-clock', flapClockText(s.flap_clock, s.command_key));
    setText('command-key', commandKeyText(s.command_key, s.session, s.capture, s.listening));
    setText('command-status', s.command_status);
    setText('battery', s.battery ? `${s.battery.volts.toFixed(2)} V (${s.battery.pct} %)` : 'waiting');
    setText('last-event', s.last_event);
    showPets(s);
    showControls(s);
    // a command is confirmed within seconds
    clearTimeout(soon);
    if (s.command_status.startsWith('sending')) soon = setTimeout(refreshStatus, 3000);
    showChips('new-chips', s.new_chips, 'New chip');
    showPassages(s);
}

async function refreshStatus() {
    try {
        const response = await fetch('/api/status', {cache: 'no-store'});
        if (!response.ok) throw new Error(response.status);
        showStatus(await response.json());
    } catch (e) {
        setConnection(false, 'Hub unreachable');
    }
}

function radioText(r) {
    if (!r.started) return 'Radio not started yet (about 10 s after the Wi-Fi connection)';
    const signal = r.frames ? `, last signal ${r.last_rssi} dBm` : '';
    return `Channel ${r.channel} - received ${r.frames} (dropped ${r.dropped})${signal} - `
        + `sent ${r.tx_done} (failed ${r.tx_failed})`;
}

function logLine(line) {
    const count = line.count > 1 ? ` (x${line.count})` : '';
    return `${line.time ?? '--:--:--'}  ${line.text}${count}`;
}

// The hub only holds its latest lines: the page keeps all those it receives.
const MAX_LINES = 5000;
const kept = new Map();    // oldest first, by boot of the hub and line number
let lastBoot = null, nextLine = 0;

function keepLines(log) {
    const note = text => kept.set(`note:${log.boot}:${log.first}`, {text: `---- ${text} ----`, count: 1});
    if (log.boot !== lastBoot) {
        if (lastBoot !== null) note('hub restarted');
        lastBoot = log.boot;
    } else if (log.first > nextLine) {
        note(`${log.first - nextLine} lines missed`);
    }
    // a line already received is updated in place: its count may have grown
    log.lines.forEach((line, i) => kept.set(`${log.boot}:${log.first + i}`, line));
    nextLine = log.first + log.lines.length;
    for (const key of kept.keys()) {
        if (kept.size <= MAX_LINES) break;
        kept.delete(key);
    }
}

const keptLines = () => Array.from(kept.values(), logLine);

function saveText(lines, filename) {
    const file = new Blob([lines.join('\n') + '\n'], {type: 'text/plain'});
    const link = element('a', {href: URL.createObjectURL(file), download: filename});
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 10000);    // after the download started
}

// Sets the tags never kept, then reads the list back, since the hub puts the default one back
// for an empty field.
async function saveFilter(url, field, refresh) {
    try {
        const response = await fetch(url, {method: 'POST',
            headers: {'Content-Type': 'application/x-www-form-urlencoded'},
            body: 'routine=' + encodeURIComponent(field.value)});
        if (!response.ok) throw new Error(response.status);
    } catch (e) {
        alert('The tags could not be saved.');
        return;
    }
    field.blur();    // else the read-back leaves what was typed in
    refresh();
}

// Empties a ring of the hub, once confirmed. False if it was not.
async function clearRing(url, what) {
    if (!confirm(`Clear the ${what}? Save it first to keep it.`)) return false;
    try {
        const response = await fetch(url, {method: 'POST'});
        if (!response.ok) throw new Error(response.status);
    } catch (e) {
        alert(`The ${what} could not be cleared.`);
        return false;
    }
    return true;
}

const debug = document.getElementById('debug');
const logSection = document.getElementById('log-section');
const rawdumpSection = document.getElementById('rawdump-section');
let clearings = 0;    // a log requested before the latest clearing is out of date
let dumpClearings = 0;    // the same for the dump, whose request takes a while: it is streamed

function showLog() {
    setPane('log', keptLines().join('\n') || 'Nothing yet');
}

// Only fetched while actually shown (both the Debug panel and the Log section itself open):
// folding either one stops the traffic.
const logRoutineField = document.getElementById('log-routine');

async function refreshLog() {
    if (!debug.open || !logSection.open) return;
    const asked = clearings;
    try {
        const response = await fetch('/api/log', {cache: 'no-store'});
        if (!response.ok) throw new Error(response.status);
        const log = await response.json();
        if (asked !== clearings) return;
        // the time shows that the log is alive even when nothing new arrives
        setText('radio', `${radioText(log.radio)} - updated ${new Date().toLocaleTimeString()}`);
        keepLines(log);
        showLog();
        // not while it is being typed in: the log is polled every few seconds
        if (document.activeElement !== logRoutineField) logRoutineField.value = log.routine ?? '';
    } catch (e) {
        setText('radio', 'Hub unreachable');
    }
}

// A frame built under heap pressure on the hub can come back with a field missing (seen: "tag"
// absent) rather than the whole request failing: never let one bad entry break the display or
// the save.
function rawdumpLine(f) {
    return `${f.time ?? '--:--:--'}  ${f.role ?? '?'}  ${(f.tag ?? '?').padEnd(10)}  ${f.hex ?? ''}`;
}

// The hub's own ring: unlike the log, nothing is kept across a fetch -- the last 100 is all
// there ever is, oldest first, as the log and the saved file are.
let lastRawdump = [];

// Only fetched while actually shown (both the Debug panel and the Raw dump section itself open):
// folding either one stops the traffic.
const routineField = document.getElementById('rawdump-routine');

async function refreshRawdump() {
    if (!debug.open || !rawdumpSection.open) return;
    const asked = dumpClearings;
    try {
        const response = await fetch('/api/rawdump', {cache: 'no-store'});
        if (!response.ok) throw new Error(response.status);
        const dump = await response.json();
        if (asked !== dumpClearings) return;    // cleared while this one was on its way
        lastRawdump = dump.frames.slice();
        setPane('rawdump', lastRawdump.map(rawdumpLine).join('\n') || 'Nothing yet');
        // not while it is being typed in: the dump is polled every few seconds
        if (document.activeElement !== routineField) routineField.value = dump.routine ?? '';
    } catch (e) {
        setText('rawdump', 'Hub unreachable');
    }
}

// Empties the ring of the hub, then what is shown: unlike the log, nothing else is kept here.
async function clearRawdump() {
    if (!await clearRing('/rawdump/clear', 'raw dump')) return;
    dumpClearings++;
    lastRawdump = [];
    setText('rawdump', 'Nothing yet');
    refreshRawdump();
}

// Empties the log of the hub, then the lines kept here: else the next request brings them back.
async function clearLog() {
    if (!await clearRing('/log/clear', 'log')) return;
    clearings++;
    kept.clear();
    lastBoot = null;    // the lines cleared before they were received are not missed ones
    showLog();
    refreshLog();
}

debug.addEventListener('toggle', refreshLog);
debug.addEventListener('toggle', refreshRawdump);
logSection.addEventListener('toggle', refreshLog);
rawdumpSection.addEventListener('toggle', refreshRawdump);
document.getElementById('save-log').addEventListener('click', () => saveText(keptLines(), 'unsure-hub-log.txt'));
document.getElementById('save-rawdump').addEventListener('click',
    () => saveText(lastRawdump.map(rawdumpLine), 'unsure-hub-rawdump.txt'));
const filterRawdump = () => saveFilter('/rawdump/filter', routineField, refreshRawdump);
const filterLog = () => saveFilter('/log/filter', logRoutineField, refreshLog);
document.getElementById('clear-rawdump').addEventListener('click', clearRawdump);
document.getElementById('filter-rawdump').addEventListener('click', filterRawdump);
routineField.addEventListener('keydown', event => {
    if (event.key === 'Enter') filterRawdump();
});
document.getElementById('pets').addEventListener('submit', event => {
    const name = event.target.elements.namedItem('name');
    if (name && !name.value.trim()
        && !confirm(`Forget ${event.submitter.dataset.pet}: its name, chip and position? Reading the flap adds `
            + 'it again as a new pet if its chip is still there.')) {
        event.preventDefault();
    }
    if (event.submitter?.name === 'remove'
        && !confirm(`Remove ${event.submitter.dataset.pet} from the flap? Its chip is deleted from the memory of `
            + 'the flap, so the pet cannot use it until it is added again with its button. The pet stays here.')) {
        event.preventDefault();
        return;
    }
    const select = event.target.elements.access;
    if ((select?.value === 'Keep Out' || select?.value === 'Locked')
        && !confirm(`${select.value} for ${event.submitter.dataset.pet}: it may be shut outside. Continue?`)) {
        event.preventDefault();
    }
});
document.getElementById('lock-controls').addEventListener('submit', event => {
    const mode = event.target.elements.lock.value;
    if ((mode === 'Locked' || mode === 'Keep Out')
        && !confirm(`${mode}: pets outside will not be able to come in. Continue?`)) {
        event.preventDefault();
    }
});
document.getElementById('clear-log').addEventListener('click', clearLog);
document.getElementById('filter-log').addEventListener('click', filterLog);
logRoutineField.addEventListener('keydown', event => {
    if (event.key === 'Enter') filterLog();
});
// Taking the address of a hub, or going back to the own one: that hub must stay unplugged
document.addEventListener('submit', event => {
    if (event.target.elements.use && !confirm('The flap will answer to this address: is the other hub unplugged?')) {
        event.preventDefault();
    }
});
document.getElementById('listen').addEventListener('submit', event => {
    if (listening && !confirm('Is the other hub unplugged? This one will answer the flap again.')) {
        event.preventDefault();
    }
});
// Every button here is a plain form submit, reloading the page: remembers the scroll position
// and which <details> sections were open across that reload, so clicking one does not also
// throw the view back to the top with everything collapsed to its default.
function saveViewState() {
    sessionStorage.setItem('scrollY', String(window.scrollY));
    const open = [...document.querySelectorAll('details[id]')].filter(d => d.open).map(d => d.id);
    localStorage.setItem('openSections', JSON.stringify(open));
}
function restoreViewState() {
    let open;
    try { open = JSON.parse(localStorage.getItem('openSections')); } catch { open = null; }
    if (open) document.querySelectorAll('details[id]').forEach(d => { d.open = open.includes(d.id); });
    const y = sessionStorage.getItem('scrollY');
    if (y !== null) window.scrollTo(0, Number(y));
}
document.addEventListener('submit', saveViewState);
restoreViewState();

refreshStatus();
setInterval(refreshStatus, 10000);
setInterval(refreshLog, 3000);
setInterval(refreshRawdump, 3000);
