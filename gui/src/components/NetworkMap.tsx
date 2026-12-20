import { useState, useMemo, useRef, useCallback, useEffect } from "react";
import { useApp, Session } from "../context/AppContext";

const NODE_SIZE = 48;
const ROOT_SIZE = 56;
const LEVEL_GAP = 160;
const NODE_GAP = 130;

/* persist drag offsets outside the component so they survive remounts
   (e.g. when the terminal panel opens/closes and the conditional
   rendering swaps the NetworkMap instance) */
let persistedDragOffsets: Record<string, { dx: number; dy: number }> = {};

interface NodePos {
  id: string;
  x: number;
  y: number;
  session?: Session;
  isRoot?: boolean;
}

function shortId(id: string): string {
  return id.substring(0, 8);
}

function beaconAgo(ts: string): string {
  if (!ts) return "";
  const epoch = parseInt(ts, 10);
  if (isNaN(epoch) || epoch === 0) return "";
  const secs = Math.floor(Date.now() / 1000) - epoch;
  if (secs < 0) return "now";
  if (secs < 60) return `${secs}s ago`;
  if (secs < 3600) return `${Math.floor(secs / 60)}m ago`;
  if (secs < 86400) return `${Math.floor(secs / 3600)}h ago`;
  return `${Math.floor(secs / 86400)}d ago`;
}

function getNodeIcon(session: Session): string {
  if (session.status === "dead" || session.status === "offline") {
    return "/pc-offline.png";
  }
  if (session.isAdmin) {
    return "/pc-admin.png";
  }
  return "/pc-online.png";
}

function getNodeOpacity(session: Session): number {
  if (session.status === "connecting" || session.status === "handshake") {
    return 0.4;
  }
  if (session.status === "dead" || session.status === "offline") {
    return 0.65;
  }
  return 1;
}

/* edge color by transport type */
function getEdgeColor(session?: Session): string {
  if (!session) return "#1e3a55";
  switch (session.transport?.toLowerCase()) {
    case "tcp": return "#3e8ab2";
    case "http": return "#2e9468";
    case "https": return "#2e9468";
    case "dns": return "#b88a30";
    case "smb": return "#8a5eb0";
    default: return "#1e3a55";
  }
}

// compute the edge point on the border of a rectangle closest to a target point
function edgePoint(
  cx: number,
  cy: number,
  halfW: number,
  halfH: number,
  tx: number,
  ty: number
): { x: number; y: number } {
  const dx = tx - cx;
  const dy = ty - cy;
  if (dx === 0 && dy === 0) return { x: cx, y: cy - halfH };

  const absDx = Math.abs(dx);
  const absDy = Math.abs(dy);

  // which side of the rectangle does the line from center to target cross?
  if (absDx * halfH > absDy * halfW) {
    // left or right edge
    const sign = dx > 0 ? 1 : -1;
    return {
      x: cx + sign * halfW,
      y: cy + (dy * halfW) / absDx,
    };
  } else {
    // top or bottom edge
    const sign = dy > 0 ? 1 : -1;
    return {
      x: cx + (dx * halfH) / absDy,
      y: cy + sign * halfH,
    };
  }
}

interface Props {
  onSelectSession: (id: string) => void;
  activeSession: string | null;
}

export default function NetworkMap({ onSelectSession, activeSession }: Props) {
  const { sessions } = useApp();
  const [hovered, setHovered] = useState<string | null>(null);
  const [tooltipPos, setTooltipPos] = useState({ x: 0, y: 0 });
  const [dragOffsets, setDragOffsetsRaw] = useState<Record<string, { dx: number; dy: number }>>(persistedDragOffsets);
  const setDragOffsets = useCallback((updater: (prev: Record<string, { dx: number; dy: number }>) => Record<string, { dx: number; dy: number }>) => {
    setDragOffsetsRaw((prev) => {
      const next = updater(prev);
      persistedDragOffsets = next;
      return next;
    });
  }, []);
  const [dragging, setDragging] = useState<string | null>(null);
  const [dragStart, setDragStart] = useState<{ mx: number; my: number; ox: number; oy: number } | null>(null);
  const containerRef = useRef<HTMLDivElement>(null);
  const svgRef = useRef<SVGSVGElement>(null);
  const didDrag = useRef(false);
  const [tick, setTick] = useState(0);
  const [containerSize, setContainerSize] = useState({ w: 800, h: 600 });

  /* track container size so SVG always fills it */
  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;
    const ro = new ResizeObserver((entries) => {
      for (const entry of entries) {
        setContainerSize({
          w: entry.contentRect.width,
          h: entry.contentRect.height,
        });
      }
    });
    ro.observe(el);
    /* initial measurement */
    setContainerSize({ w: el.clientWidth, h: el.clientHeight });
    return () => ro.disconnect();
  }, []);

  /* update beacon "ago" every 5s */
  useEffect(() => {
    const iv = setInterval(() => setTick((t) => t + 1), 5000);
    return () => clearInterval(iv);
  }, []);

  // build tree layout from sessions
  const { baseNodes, edges, viewBox } = useMemo(() => {
    const nodeList: NodePos[] = [];
    const edgeList: { from: string; to: string }[] = [];

    nodeList.push({ id: "__root__", x: 0, y: 0, isRoot: true });

    if (sessions.length === 0) {
      return {
        baseNodes: nodeList,
        edges: edgeList,
        viewBox: { x: -200, y: -50, w: 400, h: 200 },
      };
    }

    const byId = new Map(sessions.map((s) => [s.id, s]));
    const children = new Map<string, Session[]>();
    children.set("__root__", []);
    for (const s of sessions) children.set(s.id, []);

    // Only link to a parent from an earlier level. Missing or inconsistent
    // parents remain visible as separate branches below the root.
    for (const s of sessions) {
      const parent = byId.get(s.father);
      const parentId = parent && parent.id !== s.id && parent.level < s.level
        ? parent.id : "__root__";
      children.get(parentId)!.push(s);
      edgeList.push({ from: s.id, to: parentId });
    }
    for (const group of children.values()) {
      group.sort((a, b) => a.id.localeCompare(b.id));
    }

    // Leaves reserve their own columns, so neighboring subtrees cannot overlap.
    let nextLeaf = 0;
    function layout(parentId: string, depth: number): number {
      const group = children.get(parentId) || [];
      const xs = group.map((child) => layout(child.id, depth + 1));
      const x = xs.length
        ? (xs[0] + xs[xs.length - 1]) / 2
        : nextLeaf++ * NODE_GAP;
      if (parentId !== "__root__") {
        nodeList.push({ id: parentId, x, y: depth * LEVEL_GAP,
          session: byId.get(parentId) });
      }
      return x;
    }
    const rootX = layout("__root__", 0);
    nodeList[0].x = rootX;
    for (const node of nodeList) node.x -= rootX;

    let minX = -150, maxX = 150, maxY = 150;
    for (const n of nodeList) {
      if (n.x - NODE_GAP / 2 < minX) minX = n.x - NODE_GAP / 2;
      if (n.x + NODE_GAP / 2 > maxX) maxX = n.x + NODE_GAP / 2;
      if (n.y + NODE_SIZE + 60 > maxY) maxY = n.y + NODE_SIZE + 60;
    }

    const pad = 80;
    return {
      baseNodes: nodeList,
      edges: edgeList,
      viewBox: {
        x: minX - pad,
        y: -pad,
        w: maxX - minX + pad * 2,
        h: maxY + pad * 2,
      },
    };
  }, [sessions]);

  // apply drag offsets to base positions
  const nodes = useMemo(() => {
    return baseNodes.map((n) => {
      const off = dragOffsets[n.id];
      if (off) {
        return { ...n, x: n.x + off.dx, y: n.y + off.dy };
      }
      return n;
    });
  }, [baseNodes, dragOffsets]);

  const posMap = useMemo(() => {
    const m: Record<string, NodePos> = {};
    for (const n of nodes) m[n.id] = n;
    return m;
  }, [nodes]);

  function screenToSVG(clientX: number, clientY: number): { x: number; y: number } {
    const svg = svgRef.current;
    if (!svg) return { x: 0, y: 0 };
    const pt = svg.createSVGPoint();
    pt.x = clientX;
    pt.y = clientY;
    const ctm = svg.getScreenCTM();
    if (!ctm) return { x: 0, y: 0 };
    const svgPt = pt.matrixTransform(ctm.inverse());
    return { x: svgPt.x, y: svgPt.y };
  }

  function handleNodeMouseDown(id: string, e: React.MouseEvent) {
    e.preventDefault();
    e.stopPropagation();
    const svgPt = screenToSVG(e.clientX, e.clientY);
    setDragging(id);
    setDragStart({
      mx: svgPt.x,
      my: svgPt.y,
      ox: dragOffsets[id]?.dx || 0,
      oy: dragOffsets[id]?.dy || 0,
    });
    didDrag.current = false;
  }

  const handleMouseMove = useCallback((e: React.MouseEvent) => {
    if (hovered && !dragging) {
      const rect = containerRef.current?.getBoundingClientRect();
      if (rect) {
        setTooltipPos({
          x: e.clientX - rect.left + 14,
          y: e.clientY - rect.top - 8,
        });
      }
    }
  }, [hovered, dragging]);

  useEffect(() => {
    if (!dragging || !dragStart) return;
    const activeId = dragging;
    const start = dragStart;
    function onMove(e: MouseEvent) {
      const svgPt = screenToSVG(e.clientX, e.clientY);
      const dx = start.ox + (svgPt.x - start.mx);
      const dy = start.oy + (svgPt.y - start.my);
      if (Math.abs(svgPt.x - start.mx) > 3 || Math.abs(svgPt.y - start.my) > 3) {
        didDrag.current = true;
      }
      setDragOffsets((prev) => ({ ...prev, [activeId]: { dx, dy } }));
    }
    function onUp() {
      const wasClick = !didDrag.current;
      setDragging(null);
      setDragStart(null);
      if (wasClick && activeId !== "__root__") {
        onSelectSession(activeId);
      }
    }
    document.addEventListener("mousemove", onMove);
    document.addEventListener("mouseup", onUp);
    return () => {
      document.removeEventListener("mousemove", onMove);
      document.removeEventListener("mouseup", onUp);
    };
  }, [dragging, dragStart, onSelectSession]);

  function handleMouseEnter(id: string, e: React.MouseEvent) {
    if (id === "__root__" || dragging) return;
    setHovered(id);
    const rect = containerRef.current?.getBoundingClientRect();
    if (rect) {
      setTooltipPos({
        x: e.clientX - rect.left + 14,
        y: e.clientY - rect.top - 8,
      });
    }
  }

  void tick; /* used to force re-render for beacon timer */
  const hoveredSession = hovered
    ? sessions.find((s) => s.id === hovered)
    : null;

  /* fixed pixel dimensions so icons never shrink;
     use container width as minimum so the map fills the panel.
     Height does NOT track containerSize to prevent icons from
     shifting when the terminal panel opens/closes. */
  const svgW = Math.max(viewBox.w, containerSize.w, 600);
  const svgH = Math.max(viewBox.h, 600);

  /* transport badge color helper */
  function transportColor(t: string): string {
    switch (t?.toLowerCase()) {
      case "tcp": return "text-dragon-accent border-dragon-accent/20 bg-dragon-accent/5";
      case "http": case "https": return "text-dragon-green border-dragon-green/20 bg-dragon-green/5";
      case "dns": return "text-dragon-amber border-dragon-amber/20 bg-dragon-amber/5";
      case "smb": return "text-dragon-purple border-dragon-purple/20 bg-dragon-purple/5";
      default: return "text-dragon-muted border-dragon-border/30 bg-dragon-bg";
    }
  }

  return (
    <div
      ref={containerRef}
      className="relative w-full h-full overflow-auto bg-dragon-bg bg-grid"
      onMouseMove={handleMouseMove}
      onMouseLeave={() => setHovered(null)}
    >
      <svg
        ref={svgRef}
        viewBox={`${viewBox.x - (svgW - viewBox.w) / 2} ${viewBox.y} ${svgW} ${svgH}`}
        width={svgW}
        height={svgH}
        className="block"
        style={{ minWidth: svgW, minHeight: svgH }}
      >
        <defs>
          {/* glow filters */}
          <filter id="glow-blue" x="-50%" y="-50%" width="200%" height="200%">
            <feGaussianBlur stdDeviation="3" result="blur" />
            <feFlood floodColor="#5abffa" floodOpacity="0.3" />
            <feComposite in2="blur" operator="in" />
            <feMerge>
              <feMergeNode />
              <feMergeNode in="SourceGraphic" />
            </feMerge>
          </filter>
          <filter id="glow-green" x="-50%" y="-50%" width="200%" height="200%">
            <feGaussianBlur stdDeviation="2.5" result="blur" />
            <feFlood floodColor="#2e9468" floodOpacity="0.25" />
            <feComposite in2="blur" operator="in" />
            <feMerge>
              <feMergeNode />
              <feMergeNode in="SourceGraphic" />
            </feMerge>
          </filter>
          <filter id="glow-amber" x="-50%" y="-50%" width="200%" height="200%">
            <feGaussianBlur stdDeviation="2.5" result="blur" />
            <feFlood floodColor="#b88a30" floodOpacity="0.25" />
            <feComposite in2="blur" operator="in" />
            <feMerge>
              <feMergeNode />
              <feMergeNode in="SourceGraphic" />
            </feMerge>
          </filter>
          <filter id="glow-purple" x="-50%" y="-50%" width="200%" height="200%">
            <feGaussianBlur stdDeviation="2.5" result="blur" />
            <feFlood floodColor="#8a5eb0" floodOpacity="0.25" />
            <feComposite in2="blur" operator="in" />
            <feMerge>
              <feMergeNode />
              <feMergeNode in="SourceGraphic" />
            </feMerge>
          </filter>
          <filter id="glow-dragon" x="-50%" y="-50%" width="200%" height="200%">
            <feGaussianBlur stdDeviation="4" result="blur" />
            <feFlood floodColor="#5abffa" floodOpacity="0.2" />
            <feComposite in2="blur" operator="in" />
            <feMerge>
              <feMergeNode />
              <feMergeNode in="SourceGraphic" />
            </feMerge>
          </filter>

          {/* arrow markers per transport color */}
          <marker id="arrow-default" viewBox="0 0 8 6" refX="8" refY="3"
            markerWidth="8" markerHeight="6" orient="auto">
            <polygon points="0 0, 8 3, 0 6" fill="#1e3a55" />
          </marker>
          <marker id="arrow-tcp" viewBox="0 0 8 6" refX="8" refY="3"
            markerWidth="8" markerHeight="6" orient="auto">
            <polygon points="0 0, 8 3, 0 6" fill="#3e8ab2" />
          </marker>
          <marker id="arrow-http" viewBox="0 0 8 6" refX="8" refY="3"
            markerWidth="8" markerHeight="6" orient="auto">
            <polygon points="0 0, 8 3, 0 6" fill="#2e9468" />
          </marker>
          <marker id="arrow-dns" viewBox="0 0 8 6" refX="8" refY="3"
            markerWidth="8" markerHeight="6" orient="auto">
            <polygon points="0 0, 8 3, 0 6" fill="#b88a30" />
          </marker>
          <marker id="arrow-smb" viewBox="0 0 8 6" refX="8" refY="3"
            markerWidth="8" markerHeight="6" orient="auto">
            <polygon points="0 0, 8 3, 0 6" fill="#8a5eb0" />
          </marker>
        </defs>

        {/* edges: child -> parent with dynamic attachment points */}
        {edges.map((e, i) => {
          const child = posMap[e.from];
          const parent = posMap[e.to];
          if (!child || !parent) return null;

          /* hide arrow for dead/offline clients */
          const childSession = child.session;
          const isDead = childSession && (childSession.status === "dead" || childSession.status === "offline");

          const childHalf = child.isRoot ? ROOT_SIZE / 2 : NODE_SIZE / 2;
          const parentHalf = parent.isRoot ? ROOT_SIZE / 2 : NODE_SIZE / 2;

          // compute edge points on the border of each node box facing the other
          const p1 = edgePoint(child.x, child.y, childHalf, childHalf, parent.x, parent.y);
          const p2 = edgePoint(parent.x, parent.y, parentHalf, parentHalf, child.x, child.y);

          // control points for a smooth curve
          const dist = Math.hypot(p2.x - p1.x, p2.y - p1.y);
          const tension = Math.min(dist * 0.4, 50);
          const angle1 = Math.atan2(p2.y - p1.y, p2.x - p1.x);
          const angle2 = Math.atan2(p1.y - p2.y, p1.x - p2.x);

          const c1x = p1.x + Math.cos(angle1) * tension;
          const c1y = p1.y + Math.sin(angle1) * tension;
          const c2x = p2.x + Math.cos(angle2) * tension;
          const c2y = p2.y + Math.sin(angle2) * tension;

          const edgeCol = getEdgeColor(childSession);
          const transport = childSession?.transport?.toLowerCase() || "default";
          const arrowId = ["tcp", "http", "https", "dns", "smb"].includes(transport)
            ? `arrow-${transport === "https" ? "http" : transport}`
            : "arrow-default";

          const pathD = `M ${p1.x} ${p1.y} C ${c1x} ${c1y}, ${c2x} ${c2y}, ${p2.x} ${p2.y}`;

          /* midpoint of the cubic bezier at t=0.5 for label placement */
          const mt = 0.5;
          const mt1 = 1 - mt;
          const midX = mt1*mt1*mt1*p1.x + 3*mt1*mt1*mt*c1x + 3*mt1*mt*mt*c2x + mt*mt*mt*p2.x;
          const midY = mt1*mt1*mt1*p1.y + 3*mt1*mt1*mt*c1y + 3*mt1*mt*mt*c2y + mt*mt*mt*p2.y;
          const transportLabel = (childSession?.transport || "").toUpperCase();

          return (
            <g key={i}>
              {/* glow behind active edges */}
              {!isDead && (
                <path
                  d={pathD}
                  fill="none"
                  stroke={edgeCol}
                  strokeWidth="3"
                  opacity={0.08}
                />
              )}
              <path
                d={pathD}
                fill="none"
                stroke={isDead ? "#1a2535" : edgeCol}
                strokeWidth={isDead ? "1" : "2"}
                strokeDasharray={isDead ? "3 3" : undefined}
                markerEnd={isDead ? undefined : `url(#${arrowId})`}
                opacity={isDead ? 0.25 : 0.6}
                className={!isDead ? "edge-active" : undefined}
                style={!isDead ? { strokeDasharray: "6 4" } : undefined}
              />
              {/* transport label on the edge */}
              {!isDead && transportLabel && (
                <g>
                  <rect
                    x={midX - transportLabel.length * 3.5 - 5}
                    y={midY - 8}
                    width={transportLabel.length * 7 + 10}
                    height={16}
                    rx={3}
                    fill="#0a0f18"
                    fillOpacity={0.85}
                    stroke={edgeCol}
                    strokeWidth="0.5"
                    strokeOpacity={0.4}
                  />
                  <text
                    x={midX}
                    y={midY + 4}
                    textAnchor="middle"
                    fill={edgeCol}
                    fontSize="9"
                    fontFamily="monospace"
                    fontWeight="bold"
                    opacity={0.9}
                  >
                    {transportLabel}
                  </text>
                </g>
              )}
            </g>
          );
        })}

        {/* nodes */}
        {nodes.map((node) => {
          const isActive = node.id === activeSession;
          const isHov = node.id === hovered;
          const size = node.isRoot ? ROOT_SIZE : NODE_SIZE;

          if (node.isRoot) {
            return (
              <g
                key="__root__"
                onMouseDown={(ev) => handleNodeMouseDown("__root__", ev)}
                style={{ cursor: dragging === "__root__" ? "grabbing" : "grab" }}
                filter="url(#glow-dragon)"
              >
                <image
                  href="/dragon-node.png"
                  x={node.x - size / 2}
                  y={node.y - size / 2}
                  width={size}
                  height={size}
                  style={{ imageRendering: "pixelated" }}
                />
                {/* label under dragon */}
                <text
                  x={node.x}
                  y={node.y + size / 2 + 18}
                  textAnchor="middle"
                  fill="#5abffa"
                  fontSize="11"
                  fontFamily="monospace"
                  opacity={0.5}
                >
                  DRAGON
                </text>
              </g>
            );
          }

          if (!node.session) return null;
          const icon = getNodeIcon(node.session);
          const opacity = getNodeOpacity(node.session);

          const isConnecting = node.session.status === "connecting" || node.session.status === "handshake";
          const nodeClass = isConnecting ? "node-connecting" : "node-active";

          /* pick glow filter based on transport */
          let glowFilter: string | undefined;
          if (!isConnecting && node.session.status !== "dead" && node.session.status !== "offline") {
            switch (node.session.transport?.toLowerCase()) {
              case "tcp": glowFilter = "url(#glow-blue)"; break;
              case "http": case "https": glowFilter = "url(#glow-green)"; break;
              case "dns": glowFilter = "url(#glow-amber)"; break;
              case "smb": glowFilter = "url(#glow-purple)"; break;
            }
          }

          return (
            <g
              key={node.id}
              className={nodeClass}
              style={{ cursor: dragging === node.id ? "grabbing" : "grab" }}
              onMouseDown={(ev) => handleNodeMouseDown(node.id, ev)}
              onMouseEnter={(ev) => handleMouseEnter(node.id, ev)}
              onMouseLeave={() => { if (!dragging) setHovered(null); }}
              opacity={opacity}
              filter={(isActive || isHov) ? glowFilter : undefined}
            >
              {/* active selection ring */}
              {isActive && (
                <rect
                  x={node.x - size / 2 - 4}
                  y={node.y - size / 2 - 4}
                  width={size + 8}
                  height={size + 8}
                  rx={4}
                  fill="none"
                  stroke="#5abffa"
                  strokeWidth="1.5"
                  opacity={0.5}
                  strokeDasharray="4 2"
                >
                  <animate
                    attributeName="stroke-dashoffset"
                    values="0;-12"
                    dur="2s"
                    repeatCount="indefinite"
                  />
                </rect>
              )}

              {/* hover ring */}
              {isHov && !isActive && (
                <rect
                  x={node.x - size / 2 - 3}
                  y={node.y - size / 2 - 3}
                  width={size + 6}
                  height={size + 6}
                  rx={3}
                  fill="none"
                  stroke="#3e8ab2"
                  strokeWidth="0.8"
                  opacity={0.4}
                />
              )}

              <image
                href={icon}
                x={node.x - size / 2}
                y={node.y - size / 2}
                width={size}
                height={size}
                style={{
                  imageRendering: "pixelated",
                  filter: (node.session?.status === "dead" || node.session?.status === "offline")
                    ? "grayscale(1) brightness(0.5)" : undefined,
                }}
              />

              {/* admin crown indicator */}
              {node.session.isAdmin && (
                <text
                  x={node.x + size / 2 - 2}
                  y={node.y - size / 2 + 2}
                  fontSize="12"
                  textAnchor="end"
                  fill="#b04040"
                  fontFamily="monospace"
                  fontWeight="bold"
                >
                  *
                </text>
              )}

              {/* hostname */}
              <text
                x={node.x}
                y={node.y + size / 2 + 16}
                textAnchor="middle"
                fill={isActive ? "#5abffa" : "#4a6480"}
                fontSize="13"
                fontFamily="monospace"
                fontWeight={isActive ? "bold" : "normal"}
              >
                {node.session.hostname || shortId(node.id)}
              </text>
              {/* ip */}
              <text
                x={node.x}
                y={node.y + size / 2 + 30}
                textAnchor="middle"
                fill="#2a3a4a"
                fontSize="10"
                fontFamily="monospace"
              >
                {node.session.ip}
              </text>
              {/* beacon ago */}
              {node.session.lastBeacon && (
                <text
                  x={node.x}
                  y={node.y + size / 2 + 42}
                  textAnchor="middle"
                  fill={node.session.status === "dead" ? "#4a2020" : "#1e3a3a"}
                  fontSize="9"
                  fontFamily="monospace"
                >
                  {beaconAgo(node.session.lastBeacon)}
                </text>
              )}
            </g>
          );
        })}
      </svg>

      {/* tooltip */}
      {hoveredSession && !dragging && (
        <div
          className="absolute z-40 pointer-events-none bg-dragon-surface/95 border border-dragon-border/60 rounded-lg px-3 py-2.5 shadow-2xl"
          style={{
            left: tooltipPos.x,
            top: tooltipPos.y,
            maxWidth: 280,
            backdropFilter: "blur(8px)",
          }}
        >
          <div className="flex items-center gap-2 mb-1.5">
            <span className="text-dragon-accenthi text-xs font-mono font-medium">
              {shortId(hoveredSession.id)}
            </span>
            {hoveredSession.isAdmin && (
              <span className="text-[8px] px-1 py-0.5 rounded bg-dragon-red/10 text-dragon-red border border-dragon-red/20 font-bold">
                ADMIN
              </span>
            )}
            <span className={`text-[8px] px-1.5 py-0.5 rounded border font-medium ${
              hoveredSession.status === "active"
                ? "bg-dragon-green/10 text-dragon-green border-dragon-green/20"
                : hoveredSession.status === "connecting" || hoveredSession.status === "handshake"
                ? "bg-dragon-amber/10 text-dragon-amber border-dragon-amber/20"
                : "bg-dragon-dim/10 text-dragon-dim border-dragon-border/30"
            }`}>
              {hoveredSession.status}
            </span>
          </div>

          <div className="w-full h-px bg-dragon-border/30 mb-1.5" />

          <div className="space-y-0.5 text-[10px] font-mono">
            {hoveredSession.hostname && (
              <div className="flex justify-between gap-3">
                <span className="text-dragon-dim">Host</span>
                <span className="text-dragon-muted">{hoveredSession.hostname}</span>
              </div>
            )}
            <div className="flex justify-between gap-3">
              <span className="text-dragon-dim">IP</span>
              <span className="text-dragon-muted">{hoveredSession.ip}</span>
            </div>
            <div className="flex justify-between gap-3">
              <span className="text-dragon-dim">Transport</span>
              <span className={`px-1 rounded ${transportColor(hoveredSession.transport)}`}>
                {hoveredSession.transport}
              </span>
            </div>
            <div className="flex justify-between gap-3">
              <span className="text-dragon-dim">Level</span>
              <span className="text-dragon-muted">{hoveredSession.level}</span>
            </div>
            {hoveredSession.os && (
              <div className="flex justify-between gap-3">
                <span className="text-dragon-dim">OS</span>
                <span className="text-dragon-muted">{hoveredSession.os}</span>
              </div>
            )}
            {hoveredSession.lastBeacon && (
              <div className="flex justify-between gap-3">
                <span className="text-dragon-dim">Beacon</span>
                <span className="text-dragon-muted">{beaconAgo(hoveredSession.lastBeacon)}</span>
              </div>
            )}
            {hoveredSession.father && hoveredSession.father !== "N/A" && (
              <div className="flex justify-between gap-3">
                <span className="text-dragon-dim">Father</span>
                <span className="text-dragon-muted">{shortId(hoveredSession.father)}</span>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}