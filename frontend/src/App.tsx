import { AuthProvider } from "./app/providers/AuthProvider";
import { AppRouter } from "./app/AppRouter";

export default function App() {
  return (
    <AuthProvider>
      <AppRouter />
    </AuthProvider>
  );
}
