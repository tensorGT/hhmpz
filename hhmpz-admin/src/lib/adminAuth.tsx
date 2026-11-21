import React, { createContext, useCallback, useContext, useEffect, useState } from "react";
import {
  adminApi,
  AdminClaims,
  getAdminToken,
  setAdminToken,
  setAdminUnauthorizedHandler,
} from "./adminApi";

interface AdminAuthContextValue {
  claims: AdminClaims | null;
  loading: boolean;
  setSession: (token: string) => Promise<void>;
  logout: () => void;
}

const AdminAuthContext = createContext<AdminAuthContextValue | null>(null);

export function AdminAuthProvider({ children }: { children: React.ReactNode }) {
  const [claims, setClaims] = useState<AdminClaims | null>(null);
  const [loading, setLoading] = useState(true);

  const logout = useCallback(() => {
    setAdminToken(null);
    setClaims(null);
  }, []);

  const setSession = useCallback(async (token: string) => {
    setAdminToken(token);
    const me = await adminApi.me();
    setClaims(me);
  }, []);

  useEffect(() => {
    setAdminUnauthorizedHandler(logout);
    if (!getAdminToken()) {
      setLoading(false);
      return;
    }
    adminApi
      .me()
      .then((me) => setClaims(me))
      .catch(() => logout())
      .finally(() => setLoading(false));
  }, [logout]);

  return (
    <AdminAuthContext.Provider value={{ claims, loading, setSession, logout }}>
      {children}
    </AdminAuthContext.Provider>
  );
}

export function useAdminAuth() {
  const ctx = useContext(AdminAuthContext);
  if (!ctx) throw new Error("useAdminAuth must be used inside AdminAuthProvider");
  return ctx;
}
