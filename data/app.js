function setText(id, value) {
    document.getElementById(id).textContent = value ?? '-';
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

function flapClockText(clock) {
    if (clock.synced_at) return `synchronised at ${clock.synced_at}`;
    if (clock.key_proven) return 'synchronisation pending';
    return 'waiting for enough hourly clock reports (up to 9 hours)';
}

function petLine(pet) {
    const line = document.createElement('p');
    const name = document.createElement('strong');
    name.textContent = `${pet.name} : `;
    line.append(name, pet.location);
    return line;
}

function showStatus(s) {
    setConnection(s.mqtt === 'connected', MQTT_TEXT[s.mqtt]);
    setText('firmware', s.firmware);
    setText('time', s.time ?? 'waiting for NTP');
    setText('session', s.session
        ? `${s.session.id} - ${s.session.verified ? 'key verified' : 'key not verified yet'}`
        : 'waiting for the flap');
    setText('flap-clock', flapClockText(s.flap_clock));
    setText('lock-mode', s.lock_mode);
    setText('command-status', s.command_status);
    setText('battery', s.battery ? `${s.battery.volts.toFixed(2)} V (${s.battery.pct} %)` : 'waiting');
    setText('last-event', s.last_event);
    const pets = document.getElementById('pets');
    if (s.pets.length) pets.replaceChildren(...s.pets.map(petLine));
    else pets.textContent = 'No pet configured';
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

const debug = document.getElementById('debug');

// Only fetched while the log is open; newest line first.
async function refreshLog() {
    if (!debug.open) return;
    try {
        const response = await fetch('/api/log', {cache: 'no-store'});
        if (!response.ok) throw new Error(response.status);
        const log = await response.json();
        // the time shows that the log is alive even when nothing new arrives
        setText('radio', `${radioText(log.radio)} - updated ${new Date().toLocaleTimeString()}`);
        setText('log', log.lines.map(logLine).reverse().join('\n') || 'Nothing yet');
    } catch (e) {
        setText('radio', 'Hub unreachable');
    }
}

debug.addEventListener('toggle', refreshLog);
refreshStatus();
setInterval(refreshStatus, 10000);
setInterval(refreshLog, 3000);
