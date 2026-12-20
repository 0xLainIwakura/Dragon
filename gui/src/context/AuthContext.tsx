import { createContext, useContext, useState, ReactNode } from "react";
import * as api from "../api/client";

interface AuthState {
  token: string;
  username: string;
  role: string;
  serverUrl: string;
  login: (server: string, user: string, pass: string) => Promise<string | null>;
  logout: () => void;
}

const AuthContext = createContext<AuthState>(null!);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [token, setToken] = useState(api.getToken());
  const [username, setUsername] = useState(localStorage.getItem("dragon_user") || "");
  const [role, setRole] = useState(localStorage.getItem("dragon_role") || "");
  const [serverUrl, setServerUrl] = useState(api.getServer());

  async function login(server: string, user: string, pass: string): Promise<string | null> {
    api.setServer(server);
    setServerUrl(server);

    const res = await api.login(user, pass);
    if (!res.success || !res.data) {
      return res.error || "login failed";
    }

    api.setToken(res.data.token);
    setToken(res.data.token);
    setUsername(res.data.username);
    setRole(res.data.role);
    localStorage.setItem("dragon_user", res.data.username);
    localStorage.setItem("dragon_role", res.data.role);
    return null;
  }

  function logout() {
    api.clearAuth();
    setToken("");
    setUsername("");
    setRole("");
  }

  return (
    <AuthContext.Provider value={{ token, username, role, serverUrl, login, logout }}>
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  return useContext(AuthContext);
}
