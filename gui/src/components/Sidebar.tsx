import { useState } from "react";
import { useApp, Session, Listener } from "../context/AppContext";
import { useAuth } from "../context/AuthContext";
import * as api from "../api/client";
import ListenerDialog from "./ListenerDialog";
import GenerateDialog from "./GenerateDialog";
import ProfileEditor from "./ProfileEditor";
import SettingsDialog from "./SettingsDialog";
import ConfirmDialog from "./ConfirmDialog";

function shortId(id: string): string {
  return id.substring(0, 8);
}

function transportBadge(t: string): string {
  switch (t?.toLowerCase()) {
    case "tcp": return "text-dragon-accent border-dragon-accent/20 bg-dragon-accent/8 badge-tcp";
    case "http": return "text-dragon-green border-dragon-green/20 bg-dragon-green/8 badge-http";
    case "https": return "text-dragon-green border-dragon-green/20 bg-dragon-green/8 badge-https";
    case "dns": return "text-dragon-amber border-dragon-amber/20 bg-dragon-amber/8 badge-dns";
    case "smb": return "text-dragon-purple border-dragon-purple/20 bg-dragon-purple/8 badge-smb";
    default: return "text-dragon-muted border-dragon-border/30 bg-dragon-bg";
  }
}

function statusDot(status: string): string {
  switch (status) {
    case "active": return "bg-dragon-green";
    case "connecting": case "handshake": return "bg-dragon-amber";
    case "dead": case "offline": return "bg-dragon-red/50";
    default: return "bg-dragon-dim";
  }
}

function SessionItem({
  session,
  active,
  onClick,
  onRemove,
  onDisconnect,
}: {
  session: Session;
  active: boolean;
  onClick: () => void;
  onRemove: (id: string) => void;
  onDisconnect: (id: string) => void;
}) {
  const isDead = session.status === "dead" || session.status === "offline";
  const isAlive = session.status === "active";
  return (
    <button
      onClick={onClick}
      className={`session-card w-full text-left px-3 py-2.5 rounded-lg text-sm transition ${
        active
          ? "bg-dragon-accent/8 border border-dragon-accent/15 text-dragon-accenthi glow-active"
          : isDead
          ? "hover:bg-dragon-surface2 text-dragon-dim/50 border border-transparent"
          : "hover:bg-dragon-surface2 text-dragon-muted border border-transparent"
      }`}
    >
      <div className="flex items-center justify-between group">
        <div className="flex items-center gap-2">
          {/* status dot */}
          <span className={`w-1.5 h-1.5 rounded-full flex-shrink-0 ${statusDot(session.status)} ${isAlive ? "pulse-alive" : ""}`} />
          <span className={`font-mono text-xs ${isDead ? "line-through opacity-50" : ""}`}>
            {session.hostname || shortId(session.id)}
          </span>
        </div>
        <div className="flex items-center gap-1.5">
          {!isDead && (
            <button
              onClick={(e) => { e.stopPropagation(); onDisconnect(session.id); }}
              className="text-[10px] text-dragon-dim hover:text-dragon-amber opacity-0 group-hover:opacity-100 transition"
              title="Disconnect client"
            >
              [dc]
            </button>
          )}
          <button
            onClick={(e) => { e.stopPropagation(); onRemove(session.id); }}
            className="text-[10px] text-dragon-dim hover:text-dragon-red opacity-0 group-hover:opacity-100 transition"
            title="Remove client"
          >
            [x]
          </button>
        </div>
      </div>
      <div className="flex items-center gap-1.5 mt-1.5 ml-3.5">
        {isDead && (
          <span className="text-[9px] px-1.5 py-0.5 rounded bg-dragon-red/5 text-dragon-red/40 border border-dragon-red/10 font-medium">
            dead
          </span>
        )}
        <span className="text-[9px] px-1.5 py-0.5 rounded bg-dragon-bg text-dragon-muted border border-dragon-border/30">
          L{session.level}
        </span>
        <span className={`text-[9px] px-1.5 py-0.5 rounded border ${transportBadge(session.transport)}`}>
          {session.transport}
        </span>
        <span className="text-[10px] text-dragon-dim font-mono">
          {session.ip}
        </span>
      </div>
    </button>
  );
}

function ListenerItem({
  listener,
  onStop,
}: {
  listener: Listener;
  onStop: (name: string) => void;
}) {
  return (
    <div className="px-3 py-2 text-xs text-dragon-muted group rounded hover:bg-dragon-surface2/50 transition">
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-2">
          <span className="w-1.5 h-1.5 rounded-full bg-dragon-green pulse-alive flex-shrink-0" />
          <span className="font-mono text-dragon-text">{listener.name}</span>
        </div>
        <button
          onClick={() => onStop(listener.name)}
          className="text-[10px] text-dragon-dim hover:text-dragon-red opacity-0 group-hover:opacity-100 transition"
          title="Stop listener"
        >
          [x]
        </button>
      </div>
      <div className="text-[11px] mt-0.5 text-dragon-dim ml-3.5 flex items-center gap-1.5">
        <span className={`text-[9px] px-1 py-0.5 rounded border ${transportBadge(listener.proto)}`}>
          {listener.proto}
        </span>
        <span>:{listener.port}</span>
        {listener.owner && listener.owner !== "server" && (
          <span className="text-dragon-accent/60">
            [{listener.owner.startsWith("client") ? listener.owner.replace("client ", "") .substring(0, 8) : listener.owner}]
          </span>
        )}
      </div>
    </div>
  );
}

type Tab = "sessions" | "listeners";

export default function Sidebar() {
  const { sessions, listeners, activeSession, setActiveSession, refreshListeners, refreshSessions } = useApp();
  const { logout, username } = useAuth();
  const [showListener, setShowListener] = useState(false);
  const [showGenerate, setShowGenerate] = useState(false);
  const [showProfile, setShowProfile] = useState(false);
  const [showSettings, setShowSettings] = useState(false);
  const [stopTarget, setStopTarget] = useState<string | null>(null);
  const [removeTarget, setRemoveTarget] = useState<string | null>(null);
  const [disconnectTarget, setDisconnectTarget] = useState<string | null>(null);
  const [tab, setTab] = useState<Tab>("sessions");

  async function doStopListener(name: string) {
    try {
      const target = listeners.find((l) => l.name === name);
      if (target && target.ownerClientId) {
        /* remote listener on a client - walk up the chain to find L1 port */
        const sess = sessions.find((s) => s.id === target.ownerClientId);
        const level = sess ? sess.level : 1;
        /* server needs L1 listener port to find the nexthop client */
        let l1Port = parseInt(target.port, 10);
        if (sess) {
          let cur: Session | undefined = sess;
          while (cur && cur.level > 1) {
            cur = sessions.find((s) => s.id === cur!.father);
          }
          l1Port = cur ? parseInt(cur.listenerPort, 10) : parseInt(sess.listenerPort, 10);
        }
        await api.stopRemoteListener(target.ownerClientId, name, l1Port, level);
      } else {
        await api.stopListener(name);
      }
    } catch {}
    refreshListeners();
    setStopTarget(null);
  }

  async function doRemoveSession(id: string) {
    try {
      await api.removeSession(id);
    } catch {}
    refreshSessions();
    setRemoveTarget(null);
    if (activeSession === id) setActiveSession("");
  }

  async function doDisconnectSession(id: string) {
    try {
      await api.disconnectSession(id);
    } catch {}
    setTimeout(() => refreshSessions(), 1000);
    setDisconnectTarget(null);
  }

  const aliveCount = sessions.filter(s => s.status === "active").length;
  const deadCount = sessions.filter(s => s.status === "dead" || s.status === "offline").length;

  return (
    <aside className="w-64 bg-dragon-surface border-r border-dragon-border/40 flex flex-col h-screen">
      {/* header */}
      <div className="px-4 py-3 border-b border-dragon-border/40">
        <div className="flex items-center justify-between mb-1">
          <div className="flex items-center gap-2">
            <img src="/logo.png" alt="" className="w-5 h-5 logo-glow" draggable={false}
              style={{ imageRendering: "pixelated" }} />
            <span className="text-dragon-accenthi font-semibold tracking-[0.2em] text-sm">
              DRAGON
            </span>
          </div>
          <div className="flex items-center gap-2">
            <span className="text-dragon-dim text-[10px]">{username}</span>
            <button
              onClick={logout}
              className="text-dragon-dim hover:text-dragon-red text-[10px] transition"
              title="Disconnect"
            >
              [x]
            </button>
          </div>
        </div>
        <div className="brand-line mt-1" />
      </div>

      {/* tabs */}
      <div className="flex border-b border-dragon-border/40">
        <button
          onClick={() => setTab("sessions")}
          className={`flex-1 py-2 text-[10px] tracking-wider uppercase transition relative ${
            tab === "sessions"
              ? "text-dragon-accenthi"
              : "text-dragon-dim hover:text-dragon-muted"
          }`}
        >
          Sessions
          <span className="ml-1 text-[9px]">
            {aliveCount > 0 && (
              <span className="text-dragon-green">{aliveCount}</span>
            )}
            {aliveCount > 0 && deadCount > 0 && (
              <span className="text-dragon-dim">/</span>
            )}
            {deadCount > 0 && (
              <span className="text-dragon-red/50">{deadCount}</span>
            )}
            {aliveCount === 0 && deadCount === 0 && (
              <span className="text-dragon-dim">0</span>
            )}
          </span>
          {tab === "sessions" && (
            <span className="absolute bottom-0 left-1/4 right-1/4 h-px bg-dragon-accent" />
          )}
        </button>
        <button
          onClick={() => setTab("listeners")}
          className={`flex-1 py-2 text-[10px] tracking-wider uppercase transition relative ${
            tab === "listeners"
              ? "text-dragon-accenthi"
              : "text-dragon-dim hover:text-dragon-muted"
          }`}
        >
          Listeners ({listeners.length})
          {tab === "listeners" && (
            <span className="absolute bottom-0 left-1/4 right-1/4 h-px bg-dragon-accent" />
          )}
        </button>
      </div>

      {/* content */}
      <div className="flex-1 overflow-y-auto p-2 space-y-0.5">
        {tab === "sessions" && (
          <>
            {sessions.length === 0 ? (
              <div className="text-[11px] text-dragon-dim px-3 py-8 text-center">
                <div className="text-dragon-accent/20 text-2xl mb-2">...</div>
                <p>Waiting for clients</p>
              </div>
            ) : (
              sessions.map((s) => (
                <SessionItem
                  key={s.id}
                  session={s}
                  active={activeSession === s.id}
                  onClick={() => setActiveSession(s.id)}
                  onRemove={setRemoveTarget}
                  onDisconnect={setDisconnectTarget}
                />
              ))
            )}
          </>
        )}

        {tab === "listeners" && (
          <>
            {listeners.length === 0 ? (
              <div className="text-[11px] text-dragon-dim px-3 py-8 text-center">
                <div className="text-dragon-accent/20 text-2xl mb-2">...</div>
                <p>No active listeners</p>
              </div>
            ) : (
              listeners.map((l) => (
                <ListenerItem
                  key={l.name + l.port}
                  listener={l}
                  onStop={setStopTarget}
                />
              ))
            )}
          </>
        )}
      </div>

      {/* actions */}
      <div className="p-3 border-t border-dragon-border/40 space-y-1.5">
        <div className="flex gap-1.5">
          <button
            onClick={() => setShowListener(true)}
            className="btn-glow flex-1 bg-dragon-accent/8 text-dragon-accent text-xs py-2 rounded-lg border border-dragon-accent/12 hover:bg-dragon-accent/15 hover:border-dragon-accent/25 transition tracking-wide"
          >
            + Listener
          </button>
          <button
            onClick={() => setShowGenerate(true)}
            className="btn-glow flex-1 bg-dragon-accent/8 text-dragon-accent text-xs py-2 rounded-lg border border-dragon-accent/12 hover:bg-dragon-accent/15 hover:border-dragon-accent/25 transition tracking-wide"
          >
            Generate
          </button>
        </div>
        <div className="flex gap-1.5">
          <button
            onClick={() => setShowProfile(true)}
            className="flex-1 bg-dragon-bg text-dragon-dim text-[10px] py-1.5 rounded-lg border border-dragon-border/30 hover:text-dragon-muted hover:border-dragon-border/50 transition tracking-wide"
          >
            Profile
          </button>
          <button
            onClick={() => setShowSettings(true)}
            className="flex-1 bg-dragon-bg text-dragon-dim text-[10px] py-1.5 rounded-lg border border-dragon-border/30 hover:text-dragon-muted hover:border-dragon-border/50 transition tracking-wide"
          >
            Settings
          </button>
        </div>
      </div>

      {showListener && (
        <ListenerDialog onClose={() => setShowListener(false)} />
      )}
      {showGenerate && (
        <GenerateDialog onClose={() => setShowGenerate(false)} />
      )}
      {showProfile && (
        <ProfileEditor onClose={() => setShowProfile(false)} />
      )}
      {showSettings && (
        <SettingsDialog onClose={() => setShowSettings(false)} />
      )}
      {stopTarget && (
        <ConfirmDialog
          title="Stop Listener"
          message={`Stop listener "${stopTarget}"? Active connections will be dropped.`}
          confirmLabel="Stop"
          onConfirm={() => doStopListener(stopTarget)}
          onCancel={() => setStopTarget(null)}
        />
      )}
      {removeTarget && (
        <ConfirmDialog
          title="Remove Client"
          message={`Remove client ${removeTarget.substring(0, 8)}? This will delete it from the server.`}
          confirmLabel="Remove"
          onConfirm={() => doRemoveSession(removeTarget)}
          onCancel={() => setRemoveTarget(null)}
        />
      )}
      {disconnectTarget && (
        <ConfirmDialog
          title="Disconnect Client"
          message={`Disconnect client ${disconnectTarget.substring(0, 8)}? The connection will be closed server-side.`}
          confirmLabel="Disconnect"
          onConfirm={() => doDisconnectSession(disconnectTarget)}
          onCancel={() => setDisconnectTarget(null)}
        />
      )}
    </aside>
  );
}