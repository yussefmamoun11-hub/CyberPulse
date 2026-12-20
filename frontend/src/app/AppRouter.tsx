import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { lazy, Suspense } from "react";
import { ProtectedRoute } from "./ProtectedRoute";
import { AppLayout } from "../components/layout/AppLayout";
const LoginPage = lazy(() => import("../features/auth/LoginPage").then(m => ({ default: m.LoginPage })));
const ChatPage = lazy(() => import("../features/chat/ChatPage").then(m => ({ default: m.ChatPage })));
const DashboardPage = lazy(() => import("../features/dashboard/pages/DashboardPage").then(m => ({ default: m.DashboardPage })));
const WorkspacePage = lazy(() => import("../features/workspace/WorkspacePage").then(m => ({ default: m.WorkspacePage })));

const AdvisoryCatalogPage = lazy(() => import("../features/platform-completion/AdvisoryCatalogPage").then(m => ({ default: m.AdvisoryCatalogPage })));
const AssessmentEventsPage = lazy(() => import("../features/platform-completion/AssessmentEventsPage").then(m => ({ default: m.AssessmentEventsPage })));
const VerificationCenterPage = lazy(() => import("../features/platform-completion/VerificationCenterPage").then(m => ({ default: m.VerificationCenterPage })));
export function AppRouter() {
  return (
    <BrowserRouter>
      <Suspense fallback={<div className="min-h-screen p-8 text-cyber-muted">Loading CyberPulse...</div>}>
        <Routes>
        <Route path="/login" element={<LoginPage />} />
        <Route element={<ProtectedRoute />}>
          <Route element={<AppLayout />}>
            <Route index element={<Navigate to="/dashboard" replace />} />
            <Route path="/dashboard" element={<DashboardPage />} />
            <Route path="/chat" element={<ChatPage />} />
            <Route path="/assets" element={<WorkspacePage section="assets" />} />
            <Route path="/software" element={<WorkspacePage section="software" />} />
            <Route path="/vulnerabilities" element={<WorkspacePage section="vulnerabilities" />} />
            <Route path="/findings" element={<WorkspacePage section="findings" />} />
            <Route path="/evidence" element={<WorkspacePage section="evidence" />} />
            <Route path="/threat-intelligence" element={<WorkspacePage section="threat-intelligence" />} />
            <Route path="/alerts" element={<WorkspacePage section="alerts" />} />
            <Route path="/jobs" element={<WorkspacePage section="jobs" />} />
            <Route path="/remediations" element={<WorkspacePage section="remediations" />} />
            <Route path="/verification" element={<WorkspacePage section="verification" />} />
            <Route path="/reports" element={<WorkspacePage section="reports" />} />
            <Route path="/settings" element={<WorkspacePage section="settings" />} />
            <Route path="/search" element={<WorkspacePage section="search" />} />

            <Route path="/threat-intelligence/catalog" element={<AdvisoryCatalogPage />} />
            <Route path="/evidence/assessment-activity" element={<AssessmentEventsPage />} />
            <Route path="/alerts/review-queue" element={<AssessmentEventsPage reviewOnly />} />
            <Route path="/verification-center" element={<VerificationCenterPage />} />
          </Route>
        </Route>
        <Route path="*" element={<Navigate to="/dashboard" replace />} />
        </Routes>
      </Suspense>
    </BrowserRouter>
  );
}
