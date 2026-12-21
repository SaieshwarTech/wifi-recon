import React, { useEffect, useMemo, useRef, useState } from "react";

const EMPTY = {
  aps: [], clients: [], events: [],
  stats: { frames: 0, ap_count: 0, client_count: 0, uptime: 0 },
};

// -- helpers ----------------------------------------------------------------
function rssiToQuality(rssi) {
  if (rssi == null) return 0;
  const q = Math.min(100, Math.max(0, 2 * (rssi + 100))); // -100..-50 dBm -> 0..100
  return Math.round(q);
}
const ENC_CLASS = {
  OPEN: "enc-open", WEP: "enc-weak", WPA: "enc-weak",
  WPA2: "enc-ok", "WPA2/WPA3": "enc-strong", "WPA3": "enc-strong",
};
function ago(ts) {
  const s = Math.max(0, Math.round(Date.now() / 1000 - ts));
  if (s < 60) return `${s}s`;
  if (s < 3600) return `${Math.floor(s / 60)}m`;
  return `${Math.floor(s / 3600)}h`;
}

// -- live data hook ---------------------------------------------------------
function useLiveData() {
  const [data, setData] = useState(EMPTY);
  const [connected, setConnected] = useState(false);
  const wsRef = useRef(null);

  useEffect(() => {
    let stop = false;
    function connect() {
      if (stop) return;
      const proto = location.protocol === "https:" ? "wss" : "ws";
      const ws = new WebSocket(`${proto}://${location.host}/ws/activity`);
      wsRef.current = ws;
      ws.onopen = () => setConnected(true);
      ws.onmessage = (e) => { try { setData(JSON.parse(e.data)); } catch {} };
      ws.onclose = () => { setConnected(false); if (!stop) setTimeout(connect, 1500); };
      ws.onerror = () => ws.close();
    }
    connect();
    return () => { stop = true; wsRef.current?.close(); };
  }, []);

  return { data, connected };
}

// -- components -------------------------------------------------------------
function SignalBar({ rssi }) {
  const q = rssiToQuality(rssi);
  const hue = Math.round((q / 100) * 120); // red -> green
  return (
    <div className="sig">
      <div className="sig-track">
        <div className="sig-fill" style={{ width: `${q}%`, background: `hsl(${hue} 80% 50%)` }} />
      </div>
      <span className="sig-txt">{rssi == null ? "—" : `${rssi} dBm`}</span>
    </div>
  );
}

function ApRow({ ap }) {
  return (
    <tr>
      <td><SignalBar rssi={ap.rssi} /></td>
      <td className="ssid">{ap.ssid ?? <em className="hidden">&lt;hidden&gt;</em>}</td>
      <td>
        <div className="mono dim">{ap.bssid}</div>
        {ap.vendor && <div className="vendor">{ap.vendor}</div>}
      </td>
      <td className="center">{ap.channel ?? "—"}</td>
      <td><span className={`badge ${ENC_CLASS[ap.encryption] || "enc-weak"}`}>{ap.encryption}</span></td>
      <td className="center">{ap.client_count}</td>
      <td className="center dim">{ap.beacons}</td>
      <td className="dim">{ago(ap.last_seen)}</td>
    </tr>
  );
}

export default function App() {
  const { data, connected } = useLiveData();
  const [demo, setDemo] = useState(false);
  useEffect(() => {
    fetch("/api/status").then((r) => r.json()).then((s) => setDemo(!!s.demo)).catch(() => {});
  }, []);
  const aps = useMemo(
    () => [...data.aps].sort((a, b) => (b.rssi ?? -999) - (a.rssi ?? -999)),
    [data.aps]
  );
  const probing = useMemo(
    () => data.clients.filter((c) => c.probes.length > 0),
    [data.clients]
  );
  const openCount = aps.filter((a) => a.encryption === "OPEN").length;

  return (
    <div className="app">
      <header>
        <div className="brand">
          <span className="logo">▚</span>
          <div>
            <h1>wifi-recon</h1>
            <p className="sub">live 802.11 airspace monitor · own-network use only</p>
          </div>
        </div>
        <div className="status">
          <span className={`dot ${connected ? "on" : "off"}`} />
          {connected ? "live" : "reconnecting…"}
          <span className="divider" />
          <b>{data.stats.frames.toLocaleString()}</b> frames
        </div>
      </header>

      {demo && (
        <div className="demo-banner">
          PREVIEW — sample data for UI demonstration, not a live capture.
        </div>
      )}

      {data.events.length > 0 && (
        <div className="alert">
          ⚠ {data.events.length} deauth/disassoc frame(s) observed — possible
          deauth activity in your airspace.
        </div>
      )}

      <section className="tiles">
        <Tile label="Access points" value={data.stats.ap_count} />
        <Tile label="Clients" value={data.stats.client_count} />
        <Tile label="Open networks" value={openCount} warn={openCount > 0} />
        <Tile label="Probing devices" value={probing.length} />
      </section>

      <div className="grid">
        <section className="panel">
          <h2>Access points</h2>
          <table>
            <thead>
              <tr>
                <th>Signal</th><th>SSID</th><th>BSSID</th><th>Ch</th>
                <th>Security</th><th>Clients</th><th>Beacons</th><th>Seen</th>
              </tr>
            </thead>
            <tbody>
              {aps.length === 0
                ? <tr><td colSpan={8} className="empty">No access points yet — start the capture backend.</td></tr>
                : aps.map((ap) => <ApRow key={ap.bssid} ap={ap} />)}
            </tbody>
          </table>
        </section>

        <section className="panel">
          <h2>Probe requests <span className="dim">(devices leaking known networks)</span></h2>
          {probing.length === 0
            ? <p className="empty">No probe requests captured.</p>
            : (
              <ul className="probes">
                {probing.map((c) => (
                  <li key={c.mac}>
                    <span className="mono dim">{c.mac}</span>
                    {c.vendor && <span className="vendor"> · {c.vendor}</span>}
                    <span className="probe-ssids">
                      {c.probes.map((s) => <span key={s} className="chip">{s}</span>)}
                    </span>
                  </li>
                ))}
              </ul>
            )}

          <h2 className="mt">Events</h2>
          {data.events.length === 0
            ? <p className="empty">No suspicious frames.</p>
            : (
              <ul className="events">
                {[...data.events].reverse().slice(0, 12).map((e, i) => (
                  <li key={i}>
                    <span className="badge enc-weak">{e.kind}</span>
                    <span className="mono dim">{e.source} → {e.dest}</span>
                  </li>
                ))}
              </ul>
            )}
        </section>
      </div>
    </div>
  );
}

function Tile({ label, value, warn }) {
  return (
    <div className={`tile ${warn ? "tile-warn" : ""}`}>
      <div className="tile-val">{value}</div>
      <div className="tile-label">{label}</div>
    </div>
  );
}
