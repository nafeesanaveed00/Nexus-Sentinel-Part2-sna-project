import React from "react";
import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { AppShell } from "@/components/layout/AppShell";
import { AuthProvider, useAuth } from "@/context/AuthContext";
import { CiscoLabPage } from "@/pages/CiscoLabPage";
import { ComputersPage } from "@/pages/ComputersPage";
import { DashboardPage } from "@/pages/DashboardPage";
import { DepartmentsPage } from "@/pages/DepartmentsPage";
import { GroupsPage } from "@/pages/GroupsPage";
import { LoginPage } from "@/pages/LoginPage";
import { LogsPage } from "@/pages/LogsPage";
import { PasswordsPage } from "@/pages/PasswordsPage";
import { PoliciesPage } from "@/pages/PoliciesPage";
import { SettingsPage } from "@/pages/SettingsPage";
import { UsersPage } from "@/pages/UsersPage";
import { AccessHistory } from "@/pages/zero-trust/AccessHistory";
import { AccessPolicies } from "@/pages/zero-trust/AccessPolicies";
import { IdentityVerification } from "@/pages/zero-trust/IdentityVerification";
import { MFAManagement } from "@/pages/zero-trust/MFAManagement";
import { NetworkSecurity } from "@/pages/zero-trust/NetworkSecurity";
import { SecurityAlerts } from "@/pages/zero-trust/SecurityAlerts";
import { TrustedDevices } from "@/pages/zero-trust/TrustedDevices";
import { ZeroTrustDashboard } from "@/pages/zero-trust/ZeroTrustDashboard";
import { AccessControlPage } from "@/pages/sentinel/AccessControlPage";
import { AdHealthPage } from "@/pages/sentinel/AdHealthPage";
import { BackupsPage } from "@/pages/sentinel/BackupsPage";
import { CompliancePage } from "@/pages/sentinel/CompliancePage";
import { EndpointsPage } from "@/pages/sentinel/EndpointsPage";
import { EventsPage } from "@/pages/sentinel/EventsPage";
import { IncidentsPage } from "@/pages/sentinel/IncidentsPage";
import { NetworkMonitorPage } from "@/pages/sentinel/NetworkMonitorPage";
import { ReportsPage } from "@/pages/sentinel/ReportsPage";
import { ResponsePage } from "@/pages/sentinel/ResponsePage";
import { SimulationPage } from "@/pages/sentinel/SimulationPage";
import { SocDashboard } from "@/pages/sentinel/SocDashboard";
import { ThreatsPage } from "@/pages/sentinel/ThreatsPage";
import { TopologyPage } from "@/pages/sentinel/TopologyPage";
import { VulnerabilitiesPage } from "@/pages/sentinel/VulnerabilitiesPage";

const ProtectedRoute: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const { admin, loading } = useAuth();
  if (loading) {
    return (
      <div className="aurora flex min-h-screen items-center justify-center gap-3 text-sm font-medium text-slate-500">
        <span className="h-2 w-2 animate-pulse rounded-full bg-cyan-400 shadow-glow" />
        Verifying session…
      </div>
    );
  }
  if (!admin) {
    return <Navigate to="/login" replace />;
  }
  return <>{children}</>;
};

export const App: React.FC = () => {
  return (
    <AuthProvider>
      <BrowserRouter>
        <Routes>
          <Route path="/login" element={<LoginPage />} />
          <Route
            path="/"
            element={
              <ProtectedRoute>
                <AppShell />
              </ProtectedRoute>
            }
          >
            <Route index element={<SocDashboard />} />
            <Route path="events" element={<EventsPage />} />
            <Route path="incidents" element={<IncidentsPage />} />
            <Route path="threats" element={<ThreatsPage />} />
            <Route path="response" element={<ResponsePage />} />
            <Route path="simulation" element={<SimulationPage />} />
            <Route path="topology" element={<TopologyPage />} />
            <Route path="network-monitor" element={<NetworkMonitorPage />} />
            <Route path="endpoints" element={<EndpointsPage />} />
            <Route path="ad-health" element={<AdHealthPage />} />
            <Route path="vulnerabilities" element={<VulnerabilitiesPage />} />
            <Route path="compliance" element={<CompliancePage />} />
            <Route path="reports" element={<ReportsPage />} />
            <Route path="backups" element={<BackupsPage />} />
            <Route path="access-control" element={<AccessControlPage />} />
            <Route path="directory" element={<DashboardPage />} />
            <Route path="users" element={<UsersPage />} />
            <Route path="departments" element={<DepartmentsPage />} />
            <Route path="groups" element={<GroupsPage />} />
            <Route path="computers" element={<ComputersPage />} />
            <Route path="passwords" element={<PasswordsPage />} />
            <Route path="policies" element={<PoliciesPage />} />
            <Route path="network-lab" element={<CiscoLabPage />} />
            <Route path="logs" element={<LogsPage />} />
            <Route path="settings" element={<SettingsPage />} />
            <Route path="zero-trust" element={<ZeroTrustDashboard />} />
            <Route path="zero-trust/identity" element={<IdentityVerification />} />
            <Route path="zero-trust/mfa" element={<MFAManagement />} />
            <Route path="zero-trust/devices" element={<TrustedDevices />} />
            <Route path="zero-trust/policies" element={<AccessPolicies />} />
            <Route path="zero-trust/network" element={<NetworkSecurity />} />
            <Route path="zero-trust/alerts" element={<SecurityAlerts />} />
            <Route path="zero-trust/history" element={<AccessHistory />} />
          </Route>
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </BrowserRouter>
    </AuthProvider>
  );
};

export default App;
