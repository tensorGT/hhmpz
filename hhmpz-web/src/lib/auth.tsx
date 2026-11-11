import React, { createContext, useCallback, useContext, useEffect, useState } from "react";
import {
  api,
  AuthClaims,
  getStoredToken,
  OrgProfile,
  setStoredToken,
  setUnauthorizedHandler,
} from "./api";

interface AuthContextValue {
  claims: AuthClaims | null;
  org: OrgProfile | null;
  loading: boolean;
  mustResetPassword: boolean;
  setSession: (token: string, mustReset?: boolean) => Promise<void>;
  refreshOrg: () => Promise<void>;
  clearMustReset: () => void;
  logout: () => void;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [claims, setClaims] = useState<AuthClaims | null>(null);
  const [org, setOrg] = useState<OrgProfile | null>(null);
  const [loading, setLoading] = useState(true);
  const [mustResetPassword, setMustResetPassword] = useState(false);

  const logout = useCallback(() => {
    setStoredToken(null);
    setClaims(null);
    setOrg(null);
    setMustResetPassword(false);
  }, []);

  const refreshOrg = useCallback(async () => {
    if (!getStoredToken()) return;
    const [meRes, orgRes] = await Promise.all([api.me(), api.getOrg()]);
    setClaims(meRes);
    setOrg(orgRes);
  }, []);

  const setSession = useCallback(
    async (token: string, mustReset = false) => {
      setStoredToken(token);
      setMustResetPassword(mustReset);
      await refreshOrg();
    },
    [refreshOrg],
  );

  useEffect(() => {
    setUnauthorizedHandler(logout);
    const tok = getStoredToken();
    if (!tok) {
      setLoading(false);
      return;
    }
    refreshOrg()
      .catch(() => logout())
      .finally(() => setLoading(false));
  }, [logout, refreshOrg]);

  return (
    <AuthContext.Provider
      value={{
        claims,
        org,
        loading,
        mustResetPassword,
        setSession,
        refreshOrg,
        clearMustReset: () => setMustResetPassword(false),
        logout,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used inside AuthProvider");
  return ctx;
}
