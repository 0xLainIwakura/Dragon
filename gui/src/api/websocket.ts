export interface WSEvent {
  type: string;
  data: Record<string, string>;
  time: string;
}

type EventHandler = (event: WSEvent) => void;

export class DragonWebSocket {
  private ws: WebSocket | null = null;
  private url: string;
  private token: string;
  private handlers: EventHandler[] = [];
  private reconnectTimer: number | null = null;
  private alive = true;

  constructor(serverUrl: string, token: string) {
    const wsProto = serverUrl.startsWith("https") ? "wss" : "ws";
    const host = serverUrl.replace(/^https?:\/\//, "");
    this.url = `${wsProto}://${host}/api/ws?token=${token}`;
    this.token = token;
  }

  connect() {
    if (this.ws) return;
    try {
      this.ws = new WebSocket(this.url);
      this.ws.onmessage = (msg) => {
        try {
          const event: WSEvent = JSON.parse(msg.data);
          this.handlers.forEach((h) => h(event));
        } catch {}
      };
      this.ws.onclose = () => {
        this.ws = null;
        if (this.alive) {
          this.reconnectTimer = window.setTimeout(() => this.connect(), 3000);
        }
      };
      this.ws.onerror = () => {
        this.ws?.close();
      };
    } catch {}
  }

  onEvent(handler: EventHandler) {
    this.handlers.push(handler);
    return () => {
      this.handlers = this.handlers.filter((h) => h !== handler);
    };
  }

  disconnect() {
    this.alive = false;
    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer);
    }
    this.ws?.close();
    this.ws = null;
  }
}
