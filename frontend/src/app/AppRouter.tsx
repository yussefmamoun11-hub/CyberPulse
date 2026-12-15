import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { ProtectedRoute } from "./ProtectedRoute";
import { AppLayout } from "../components/layout/AppLayout";
import { LoginPage } from "../features/auth/LoginPage";
import { ChatPage } from "../features/chat/ChatPage";
import { DashboardPage } from "../features/dashboard/pages/DashboardPage";
import { AssetsPage } from "../features/assets/pages/AssetsPage";
import { VulnerabilitiesPage } from "../features/vulnerabilities/pages/VulnerabilitiesPage";
import { EvidencePage } from "../features/evidence/pages/EvidencePage";
import { AlertsPage } from "../features/alerts/pages/AlertsPage";
import { RemediationsPage } from "../features/remediations/pages/RemediationsPage";

export function AppRouter() {
  return (
    <BrowserRouter>
      <Routes>
        <Route path="/login" element={<LoginPage />} />
        <Route element={<ProtectedRoute />}>
          <Route element={<AppLayout />}>
            <Route index element={<Navigate to="/chat" replace />} />
            <Route path="/chat" element={<ChatPage />} />
            <Route path="/dashboard" element={<DashboardPage />} />
            <Route path="/assets" element={<AssetsPage />} />
            <Route path="/vulnerabilities" element={<VulnerabilitiesPage />} />
            <Route path="/evidence" element={<EvidencePage />} />
            <Route path="/alerts" element={<AlertsPage />} />
            <Route path="/remediations" element={<RemediationsPage />} />
          </Route>
        </Route>
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </BrowserRouter>
  );
}
