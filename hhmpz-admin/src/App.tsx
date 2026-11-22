import React from "react";
import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { AdminAuthProvider, useAdminAuth } from "./lib/adminAuth";
import { AdminLoginPage } from "./pages/AdminLoginPage";
import { AdminLayout } from "./components/AdminLayout";
import { OverviewPage } from "./pages/OverviewPage";
import { PollerPage } from "./pages/PollerPage";
import { OrgsPage } from "./pages/OrgsPage";
import { OrgDetailPage } from "./pages/OrgDetailPage";
import { SupportPage } from "./pages/SupportPage";
import { SecurityPage } from "./pages/SecurityPage";
import { PlatformPage } from "./pages/PlatformPage";
import { TeamAuditPage } from "./pages/TeamAuditPage";

function RequireAdmin({ children }: { children: React.ReactNode }) {
  const { claims, loading } = useAdminAuth();
  if (loading) {
    return (
      <div style={{ minHeight: "100vh", display: "grid", placeItems: "center", color: "var(--muted)" }}>
        Loading admin portal...
      </div>
    );
  }
  if (!claims) return <Navigate to="/login" replace />;
  return <>{children}</>;
}

export function App() {
  return (
    <AdminAuthProvider>
      <BrowserRouter>
        <Routes>
          <Route path="/login" element={<AdminLoginPage />} />
          <Route
            path="/"
            element={
              <RequireAdmin>
                <AdminLayout />
              </RequireAdmin>
            }
          >
            <Route index element={<OverviewPage />} />
            <Route path="poller" element={<PollerPage />} />
            <Route path="orgs" element={<OrgsPage />} />
            <Route path="orgs/:id" element={<OrgDetailPage />} />
            <Route path="support" element={<SupportPage />} />
            <Route path="security" element={<SecurityPage />} />
            <Route path="platform" element={<PlatformPage />} />
            <Route path="team" element={<TeamAuditPage />} />
          </Route>
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </BrowserRouter>
    </AdminAuthProvider>
  );
}
