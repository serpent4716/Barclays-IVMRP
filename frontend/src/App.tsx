import React from 'react';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { AuthProvider, useAuth } from './auth/AuthContext';
import { canAccessSection, defaultPathForRole, SectionId } from './auth/roles';
import { AppShell } from './components/AppShell';
import { LandingPage } from './pages/LandingPage';
import { AuthPage } from './pages/AuthPage';
import { ExecutivePage } from './pages/ExecutivePage';
import { OverviewPage } from './pages/OverviewPage';
import { FindingsPage } from './pages/FindingsPage';
import { AssetsPage } from './pages/AssetsPage';
import { AttackPathsPage } from './pages/AttackPathsPage';
import { RemediationPage } from './pages/RemediationPage';
import { ExceptionsPage } from './pages/ExceptionsPage';
import { ImportsPage } from './pages/ImportsPage';
import { IntegrationsPage } from './pages/IntegrationsPage';
import { AuditPage } from './pages/AuditPage';
import { GovernancePage } from './pages/GovernancePage';
import { AssistantPage } from './pages/AssistantPage';

const queryClient = new QueryClient();

function Guard({ section, children }: { section: SectionId; children: React.ReactNode }) {
  const { user, loading } = useAuth();
  if (loading) return <div className="card">Loading session...</div>;
  if (!user) return <Navigate to="/" replace />;
  if (!canAccessSection(user.role, section)) {
    return <Navigate to={defaultPathForRole(user.role)} replace />;
  }
  return <>{children}</>;
}

function ProtectedShell() {
  const { user, loading } = useAuth();
  if (loading) {
    return (
      <div className="content">
        <div className="card">Loading session...</div>
      </div>
    );
  }
  if (!user) return <Navigate to="/" replace />;
  return <AppShell />;
}

export function AppRoutes() {
  return (
    <Routes>
      <Route path="/" element={<LandingPage />} />
      <Route path="/index.html" element={<Navigate to="/" replace />} />
      <Route path="/login" element={<AuthPage />} />
      <Route element={<ProtectedShell />}>
        <Route path="executive" element={<Guard section="executive"><ExecutivePage /></Guard>} />
        <Route path="overview" element={<Guard section="overview"><OverviewPage /></Guard>} />
        <Route path="findings" element={<Guard section="findings"><FindingsPage /></Guard>} />
        <Route path="assets" element={<Guard section="assets"><AssetsPage /></Guard>} />
        <Route path="attack-paths" element={<Guard section="attack-paths"><AttackPathsPage /></Guard>} />
        <Route path="remediation" element={<Guard section="remediation"><RemediationPage /></Guard>} />
        <Route path="exceptions" element={<Guard section="exceptions"><ExceptionsPage /></Guard>} />
        <Route path="imports" element={<Navigate to="/integrations" replace />} />
        <Route path="integrations" element={<Guard section="integrations"><IntegrationsPage /></Guard>} />
        <Route path="audit" element={<Guard section="audit"><AuditPage /></Guard>} />
        <Route path="governance" element={<Guard section="governance"><GovernancePage /></Guard>} />
        <Route path="assistant" element={<Guard section="assistant"><AssistantPage /></Guard>} />
      </Route>
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}

export function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <AuthProvider>
        <BrowserRouter>
          <AppRoutes />
        </BrowserRouter>
      </AuthProvider>
    </QueryClientProvider>
  );
}

export default App;
