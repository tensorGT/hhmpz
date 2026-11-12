import React from "react";
import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { AuthProvider, useAuth } from "./lib/auth";
import { LandingPage } from "./pages/LandingPage";
import { LoginPage } from "./pages/LoginPage";
import { RegisterPage } from "./pages/RegisterPage";
import { ChangePasswordPage } from "./pages/ChangePasswordPage";
import { DashboardLayout } from "./components/DashboardLayout";
import { FindingsPage } from "./pages/FindingsPage";
import { RulesPage } from "./pages/RulesPage";
import { VerifiersPage } from "./pages/VerifiersPage";
import { AlertsPage } from "./pages/AlertsPage";
import { AuditPage } from "./pages/AuditPage";
import { SettingsPage } from "./pages/SettingsPage";

function RequireAuth({ children }: { children: React.ReactNode }) {
  const { claims, loading, mustResetPassword } = useAuth();
  if (loading) {
    return (
      <div style={{ minHeight: "100vh", display: "grid", placeItems: "center", color: "var(--muted)" }}>
        Loading workspace...
      </div>
    );
  }
  if (!claims) {
    return <Navigate to="/login" replace />;
  }
  if (mustResetPassword) {
    return <Navigate to="/app/change-password" replace />;
  }
  return <>{children}</>;
}

function RequireTokenOnly({ children }: { children: React.ReactNode }) {
  const { claims, loading } = useAuth();
  if (loading) return null;
  if (!claims) return <Navigate to="/login" replace />;
  return <>{children}</>;
}

export function App() {
  return (
    <AuthProvider>
      <BrowserRouter>
        <Routes>
          <Route path="/" element={<LandingPage />} />
          <Route path="/login" element={<LoginPage />} />
          <Route path="/register" element={<RegisterPage />} />
          <Route
            path="/app/change-password"
            element={
              <RequireTokenOnly>
                <ChangePasswordPage />
              </RequireTokenOnly>
            }
          />
          <Route
            path="/app"
            element={
              <RequireAuth>
                <DashboardLayout />
              </RequireAuth>
            }
          >
            <Route index element={<Navigate to="findings" replace />} />
            <Route path="findings" element={<FindingsPage />} />
            <Route path="rules" element={<RulesPage />} />
            <Route path="verifiers" element={<VerifiersPage />} />
            <Route path="alerts" element={<AlertsPage />} />
            <Route path="audit" element={<AuditPage />} />
            <Route path="settings" element={<SettingsPage />} />
          </Route>
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </BrowserRouter>
    </AuthProvider>
  );
}
