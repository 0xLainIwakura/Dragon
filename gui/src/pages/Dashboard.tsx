import { useState, useCallback } from "react";
import Sidebar from "../components/Sidebar";
import Terminal from "../components/Terminal";
import EventLog from "../components/EventLog";
import NetworkMap from "../components/NetworkMap";
import { useApp } from "../context/AppContext";

export default function Dashboard() {
  const { activeSession, setActiveSession, globalLog } = useApp();
  const [showLog, setShowLog] = useState(false);
  // split as percentage so it stays responsive on any screen size
  const [splitPercent, setSplitPercent] = useState(50);
  const [isDragging, setIsDragging] = useState(false);

  function handleSelectSession(id: string) {
    setActiveSession(id);
  }

  function handleCloseTerminal() {
    setActiveSession(null);
  }

  const handleDragStart = useCallback((e: React.MouseEvent) => {
    e.preventDefault();
    setIsDragging(true);

    const container = (e.target as HTMLElement).closest("[data-split]");
    if (!container) return;

    function onMove(ev: MouseEvent) {
      const rect = container!.getBoundingClientRect();
      const y = ev.clientY - rect.top;
      const pct = Math.max(20, Math.min(80, (y / rect.height) * 100));
      setSplitPercent(pct);
    }

    function onUp() {
      setIsDragging(false);
      document.removeEventListener("mousemove", onMove);
      document.removeEventListener("mouseup", onUp);
    }

    document.addEventListener("mousemove", onMove);
    document.addEventListener("mouseup", onUp);
  }, []);

  const unreadCount = globalLog.length;

  return (
    <div className="min-h-screen bg-dragon-bg flex">
      <Sidebar />

      <main className="flex-1 flex flex-col h-screen overflow-hidden">
        {/* split container for map + terminal */}
        <div className="flex-1 flex flex-col min-h-0" data-split>
          {activeSession ? (
            <>
              {/* network map (top portion) */}
              <div
                className="min-h-0 overflow-hidden"
                style={{ height: `${splitPercent}%` }}
              >
                <NetworkMap
                  onSelectSession={handleSelectSession}
                  activeSession={activeSession}
                />
              </div>

              {/* drag handle */}
              <div
                className={`h-2 flex-shrink-0 cursor-ns-resize flex items-center justify-center transition-colors group ${
                  isDragging
                    ? "bg-dragon-accent/15"
                    : "bg-dragon-surface hover:bg-dragon-accent/8"
                }`}
                onMouseDown={handleDragStart}
              >
                <div className={`w-10 h-0.5 rounded-full transition-colors ${
                  isDragging ? "bg-dragon-accent/50" : "bg-dragon-border/40 group-hover:bg-dragon-accent/30"
                }`} />
              </div>

              {/* terminal (bottom portion) */}
              <div
                className="min-h-0 flex flex-col border-t border-dragon-border/40"
                style={{ height: `${100 - splitPercent}%` }}
              >
                <Terminal
                  sessionId={activeSession}
                  onClose={handleCloseTerminal}
                />
              </div>
            </>
          ) : (
            /* no session selected: map fills everything */
            <NetworkMap
              onSelectSession={handleSelectSession}
              activeSession={activeSession}
            />
          )}
        </div>

        {/* event log toggle */}
        <div className="border-t border-dragon-border/40 flex-shrink-0">
          <button
            onClick={() => setShowLog(!showLog)}
            className="w-full px-4 py-1.5 flex items-center justify-between text-[10px] text-dragon-dim hover:text-dragon-muted bg-dragon-surface transition group"
          >
            <div className="flex items-center gap-2">
              <span className="tracking-wider uppercase">Event Log</span>
              {unreadCount > 0 && !showLog && (
                <span className="text-[9px] px-1.5 py-0.5 rounded-full bg-dragon-accent/10 text-dragon-accent border border-dragon-accent/15">
                  {unreadCount}
                </span>
              )}
            </div>
            <span className="text-dragon-dim/50 group-hover:text-dragon-muted transition">
              {showLog ? "\u25BC" : "\u25B2"}
            </span>
          </button>
          {showLog && <EventLog />}
        </div>
      </main>
    </div>
  );
}