import { Navigate, Outlet } from "react-router-dom";
import { useAuth } from "./providers/AuthProvider";
import { LoadingState } from "../components/common/LoadingState";

export function ProtectedRoute() {
  const { user, loading } = useAuth();

  if (loading) {
    return <LoadingState label="Restoring secure session..." fullScreen />;
  }

  return user ? <Outlet /> : <Navigate to="/login" replace />;
}
