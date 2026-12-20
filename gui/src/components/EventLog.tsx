import { useRef, useEffect } from "react";
import { useApp } from "../context/AppContext";

function eventColor(text: string): string {
  if (text.includes("error") || text.includes("fail")) return "text-dragon-red";
  if (text.includes("new_session") || text.includes("connected")) return "text-dragon-green";
  if (text.includes("command_output")) return "text-dragon-accenthi";
  if (text.includes("disconnect") || text.includes("dead")) return "text-dragon-amber";
  if (text.includes("listener")) return "text-dragon-accent";
  return "text-dragon-muted";
}

function eventPrefix(text: string): string {
  if (text.includes("error") || text.includes("fail")) return "[!]";
  if (text.includes("new_session") || text.includes("connected")) return "[+]";
  if (text.includes("command_output")) return "[>]";
  if (text.includes("disconnect") || text.includes("dead")) return "[-]";
  if (text.includes("listener")) return "[*]";
  return "[.]";
}

export default function EventLog() {
  const { globalLog } = useApp();
  const bottomRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [globalLog.length]);

  return (
    <div className="h-40 overflow-y-auto bg-dragon-bg px-4 py-2 font-mono text-[11px]">
      {globalLog.length === 0 && (
        <p className="text-dragon-dim/40 py-4 text-center text-[10px]">No events yet</p>
      )}
      {globalLog.map((line, i) => {
        const col = eventColor(line.text);
        const pfx = eventPrefix(line.text);
        return (
          <div key={i} className="text-dragon-dim leading-relaxed flex gap-2">
            <span className="text-dragon-dim/40 text-[10px] select-none flex-shrink-0">
              {line.time}
            </span>
            <span className={`${col} text-[10px] flex-shrink-0 font-bold`}>{pfx}</span>
            <span className={col}>{line.text}</span>
          </div>
        );
      })}
      <div ref={bottomRef} />
    </div>
  );
}