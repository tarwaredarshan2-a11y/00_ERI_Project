import React from "react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { getToken } from "./services/api";
import { Login } from "./pages/Login";
import { RequestAccess } from "./pages/RequestAccess";
import { Overview } from "./pages/Overview";
import { Incidents } from "./pages/Incidents";
import { IncidentDetails } from "./pages/IncidentDetails";
import { InvestigationWorkspace } from "./pages/InvestigationWorkspace";
import { EmailSecurity } from "./pages/EmailSecurity";
import { FileSecurity } from "./pages/FileSecurity";
import { NetworkSecurity } from "./pages/NetworkSecurity";
import { LogAnalysis } from "./pages/LogAnalysis";
import { AgentManagement } from "./pages/AgentManagement";
import { AgentNetwork } from "./pages/AgentNetwork";
import { CorrelationExplorer } from "./pages/CorrelationExplorer";
import { Reports } from "./pages/Reports";
import { Integrations } from "./pages/Integrations";
import { UsersDevices } from "./pages/UsersDevices";
import { Settings } from "./pages/Settings";
import { PlatformOwner } from "./pages/PlatformOwner";

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 10_000,
      refetchInterval: 15_000,
      refetchOnWindowFocus: false,
    },
  },
});

const ProtectedRoute: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  if (!getToken()) {
    return <Navigate to="/login" replace />;
  }
  return <>{children}</>;
};

export const App: React.FC = () => (
  <QueryClientProvider client={queryClient}>
    <BrowserRouter>
      <Routes>
        <Route path="/login" element={<Login />} />
        <Route path="/request-access" element={<RequestAccess />} />
        <Route path="/" element={<ProtectedRoute><Overview /></ProtectedRoute>} />
        <Route path="/incidents" element={<ProtectedRoute><Incidents /></ProtectedRoute>} />
        <Route path="/incidents/:id" element={<ProtectedRoute><IncidentDetails /></ProtectedRoute>} />
        <Route path="/investigations" element={<ProtectedRoute><InvestigationWorkspace /></ProtectedRoute>} />
        <Route path="/agents/email" element={<ProtectedRoute><EmailSecurity /></ProtectedRoute>} />
        <Route path="/agents/file" element={<ProtectedRoute><FileSecurity /></ProtectedRoute>} />
        <Route path="/agents/network" element={<ProtectedRoute><NetworkSecurity /></ProtectedRoute>} />
        <Route path="/agents/log" element={<ProtectedRoute><LogAnalysis /></ProtectedRoute>} />
        <Route path="/agents/manage" element={<ProtectedRoute><AgentManagement /></ProtectedRoute>} />
        <Route path="/agent-network" element={<ProtectedRoute><AgentNetwork /></ProtectedRoute>} />
        <Route path="/correlations" element={<ProtectedRoute><CorrelationExplorer /></ProtectedRoute>} />
        <Route path="/reports" element={<ProtectedRoute><Reports /></ProtectedRoute>} />
        <Route path="/integrations" element={<ProtectedRoute><Integrations /></ProtectedRoute>} />
        <Route path="/users-devices" element={<ProtectedRoute><UsersDevices /></ProtectedRoute>} />
        <Route path="/settings" element={<ProtectedRoute><Settings /></ProtectedRoute>} />
        <Route path="/platform-owner" element={<ProtectedRoute><PlatformOwner /></ProtectedRoute>} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </BrowserRouter>
  </QueryClientProvider>
);

export default App;
