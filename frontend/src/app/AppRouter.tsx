import { lazy, Suspense } from "react";
import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";

import { ProtectedRoute } from "./ProtectedRoute";
import { AppLayout } from "../components/layout/AppLayout";

const LoginPage = lazy(() =>
  import("../features/auth/LoginPage").then((module) => ({
    default: module.LoginPage,
  })),
);
const ChatPage = lazy(() =>
  import("../features/chat/ChatPage").then((module) => ({
    default: module.ChatPage,
  })),
);
const DashboardPage = lazy(() =>
  import("../features/dashboard/pages/DashboardPage").then((module) => ({
    default: module.DashboardPage,
  })),
);
const WorkspacePage = lazy(() =>
  import("../features/workspace/WorkspacePage").then((module) => ({
    default: module.WorkspacePage,
  })),
);
const AssetsPage = lazy(() =>
  import("../features/assets/pages/AssetsPage").then((module) => ({
    default: module.AssetsPage,
  })),
);
const VulnerabilitiesPage = lazy(() =>
  import("../features/vulnerabilities/pages/VulnerabilitiesPage").then((module) => ({
    default: module.VulnerabilitiesPage,
  })),
);
const EvidencePage = lazy(() =>
  import("../features/evidence/pages/EvidencePage").then((module) => ({
    default: module.EvidencePage,
  })),
);
const AlertsPage = lazy(() =>
  import("../features/alerts/pages/AlertsPage").then((module) => ({
    default: module.AlertsPage,
  })),
);
const RemediationsPage = lazy(() =>
  import("../features/remediations/pages/RemediationsPage").then((module) => ({
    default: module.RemediationsPage,
  })),
);
const AdvisoryCatalogPage = lazy(() =>
  import("../features/platform-completion/AdvisoryCatalogPage").then((module) => ({
    default: module.AdvisoryCatalogPage,
  })),
);
const AssessmentEventsPage = lazy(() =>
  import("../features/platform-completion/AssessmentEventsPage").then((module) => ({
    default: module.AssessmentEventsPage,
  })),
);
const VerificationCenterPage = lazy(() =>
  import("../features/platform-completion/VerificationCenterPage").then((module) => ({
    default: module.VerificationCenterPage,
  })),
);

export function AppRouter() {
  return (
    <BrowserRouter>
      <Suspense
        fallback={
          <div className="min-h-screen p-8 text-cyber-muted">
            Loading CyberPulse...
          </div>
        }
      >
        <Routes>
          <Route path="/login" element={<LoginPage />} />
          <Route element={<ProtectedRoute />}>
            <Route element={<AppLayout />}>
              <Route index element={<Navigate to="/dashboard" replace />} />
              <Route path="/dashboard" element={<DashboardPage />} />
              <Route path="/chat" element={<ChatPage />} />
              <Route path="/assets" element={<AssetsPage />} />
              <Route path="/software" element={<WorkspacePage section="software" />} />
              <Route path="/vulnerabilities" element={<VulnerabilitiesPage />} />
              <Route path="/findings" element={<WorkspacePage section="findings" />} />
              <Route path="/evidence" element={<EvidencePage />} />
              <Route
                path="/threat-intelligence"
                element={<WorkspacePage section="threat-intelligence" />}
              />
              <Route path="/alerts" element={<AlertsPage />} />
              <Route path="/jobs" element={<WorkspacePage section="jobs" />} />
              <Route path="/remediations" element={<RemediationsPage />} />
              <Route path="/verification" element={<WorkspacePage section="verification" />} />
              <Route path="/reports" element={<WorkspacePage section="reports" />} />
              <Route path="/settings" element={<WorkspacePage section="settings" />} />
              <Route path="/search" element={<WorkspacePage section="search" />} />

              <Route path="/threat-intelligence/catalog" element={<AdvisoryCatalogPage />} />
              <Route
                path="/evidence/assessment-activity"
                element={<AssessmentEventsPage />}
              />
              <Route
                path="/alerts/review-queue"
                element={<AssessmentEventsPage reviewOnly />}
              />
              <Route path="/verification-center" element={<VerificationCenterPage />} />
            </Route>
          </Route>
          <Route path="*" element={<Navigate to="/dashboard" replace />} />
        </Routes>
      </Suspense>
    </BrowserRouter>
  );
}
