import React, { useState, useEffect } from 'react';
import { BrowserRouter, Routes, Route } from 'react-router-dom';
import Layout from './components/Layout';
import DashboardPage from './pages/DashboardPage';
import TrafficPage from './pages/TrafficPage';
import ThreatsPage from './pages/ThreatsPage';
import ModelsPage from './pages/ModelsPage';
import ExplainPage from './pages/ExplainPage';
import SignaturesPage from './pages/SignaturesPage';
import SettingsPage from './pages/SettingsPage';
import { fetchHealth, HealthStatus } from './api/client';

function App() {
  const [health, setHealth] = useState<HealthStatus | null>(null);

  useEffect(() => {
    const check = () => {
      fetchHealth()
        .then((r) => setHealth(r.data))
        .catch(() => setHealth(null));
    };
    check();
    const id = setInterval(check, 5000);
    return () => clearInterval(id);
  }, []);

  return (
    <BrowserRouter>
      <Layout health={health ? { status: health.status, version: health.version } : null}>
        <Routes>
          <Route path="/" element={<DashboardPage />} />
          <Route path="/traffic" element={<TrafficPage />} />
          <Route path="/threats" element={<ThreatsPage />} />
          <Route path="/models" element={<ModelsPage />} />
          <Route path="/explain" element={<ExplainPage />} />
          <Route path="/signatures" element={<SignaturesPage />} />
          <Route path="/settings" element={<SettingsPage />} />
        </Routes>
      </Layout>
    </BrowserRouter>
  );
}

export default App;
