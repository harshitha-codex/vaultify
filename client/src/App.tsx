import React from "react";
import { AuthView } from "./components/AuthView";
import { Dashboard } from "./components/Dashboard";
import { useAppSelector } from "./store/hooks";

export const App: React.FC = () => {
  const status = useAppSelector((s) => s.auth.status);
  return status === "unlocked" ? <Dashboard /> : <AuthView />;
};
export default App;
