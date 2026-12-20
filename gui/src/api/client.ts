export interface APIResponse<T = any> {
  success: boolean;
  data?: T;
  error?: string;
}

export interface LoginResponse {
  token: string;
  username: string;
  role: string;
}

export interface CommandResponse {
  output: string;
}

export interface SessionRaw {
  raw: string;
}

export interface StatusResponse {
  c2_running: boolean;
  mongo_connected: boolean;
  ws_clients: number;
}

let baseURL = localStorage.getItem("dragon_server") || "http://localhost:40056";
let authToken = localStorage.getItem("dragon_token") || "";

export function setServer(url: string) {
  baseURL = url.replace(/\/+$/, "");
  localStorage.setItem("dragon_server", baseURL);
}

export function getServer(): string {
  return baseURL;
}

export function setToken(token: string) {
  authToken = token;
  localStorage.setItem("dragon_token", token);
}

export function getToken(): string {
  return authToken;
}

export function clearAuth() {
  authToken = "";
  localStorage.removeItem("dragon_token");
}

export async function request<T>(
  method: string,
  path: string,
  body?: any
): Promise<APIResponse<T>> {
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
  };
  if (authToken) {
    headers["Authorization"] = `Bearer ${authToken}`;
  }

  const res = await fetch(`${baseURL}${path}`, {
    method,
    headers,
    body: body ? JSON.stringify(body) : undefined,
  });

  if (res.status === 401) {
    clearAuth();
    window.location.reload();
    return { success: false, error: "session expired" };
  }

  return res.json();
}

// auth
export function login(username: string, password: string) {
  return request<LoginResponse>("POST", "/api/auth/login", { username, password });
}

// status
export function getStatus() {
  return request<StatusResponse>("GET", "/api/status");
}

// sessions
export function getSessions() {
  return request<SessionRaw>("GET", "/api/sessions");
}

// send command to a session
export function sessionCommand(id: string, command: string) {
  return request<CommandResponse>("POST", `/api/sessions/${id}/command`, { command });
}

// remove a session
export function removeSession(id: string) {
  return request<CommandResponse>("DELETE", `/api/sessions/${id}`);
}

// disconnect a session (close connection server-side)
export function disconnectSession(id: string) {
  return request<CommandResponse>("POST", `/api/sessions/${id}/disconnect`);
}

// raw command to the C2 server
export function rawCommand(command: string) {
  return request<CommandResponse>("POST", "/api/command", { command });
}

// listeners
export function getListeners() {
  return request<CommandResponse>("GET", "/api/listeners");
}

export function startListener(name: string, protocol: string, port: number) {
  return request<CommandResponse>("POST", "/api/listeners", { name, protocol, port });
}

export function stopListener(name: string) {
  return request<CommandResponse>("DELETE", `/api/listeners/${name}`);
}

export function stopRemoteListener(sessionId: string, name: string, port: number, level: number) {
  return request<CommandResponse>("DELETE", `/api/sessions/${sessionId}/listener/${name}?port=${port}&level=${level}`);
}

// execute assembly (in-memory PE execution)
export function execMemory(sessionId: string, dataB64: string, args?: string) {
  const body: any = { data: dataB64 };
  if (args) body.args = args;
  return request<CommandResponse>("POST", `/api/sessions/${sessionId}/execmem`, body);
}

// generate payload
export interface GenerateRequest {
  transport: string;
  level: number;
  ip: string;
  port: number;
  listener_name: string;
  father_id?: string;
}

export function generatePayload(req: GenerateRequest) {
  return request<CommandResponse>("POST", "/api/generate", req);
}

// malleable profile
export interface ProfileData {
  content: string;
  path: string;
}

export function getProfile() {
  return request<ProfileData>("GET", "/api/profile");
}

export function saveProfile(content: string) {
  return request<CommandResponse>("PUT", "/api/profile", { content });
}

export function reloadProfile() {
  return request<CommandResponse>("POST", "/api/profile/reload");
}

export function getCurrentProfile() {
  return request<CommandResponse>("GET", "/api/profile/current");
}

// generated output files
export interface OutputFileData {
  filename: string;
  data: string;  // base64 encoded
  size: string;
}

export function listOutputFiles() {
  return request<string[]>("GET", "/api/output");
}

export function downloadOutputFile(filename: string) {
  return request<OutputFileData>("GET", `/api/output/${encodeURIComponent(filename)}`);
}