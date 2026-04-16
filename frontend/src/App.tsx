import React, { useState, useEffect } from 'react';
import axios from 'axios';

interface HealthStatus {
  status: string;
  version: string;
  timestamp: string;
  gpu_status?: {
    cuda_available: boolean;
    device_count: number;
    devices: string[];
  };
}

function App() {
  const [health, setHealth] = useState<HealthStatus | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const checkHealth = async () => {
      try {
        const response = await axios.get('http://localhost:8000/health');
        setHealth(response.data);
        setError(null);
      } catch (err) {
        setError('Failed to connect to backend');
        console.error(err);
      } finally {
        setLoading(false);
      }
    };

    checkHealth();
    const interval = setInterval(checkHealth, 5000);
    return () => clearInterval(interval);
  }, []);

  return (
    <div className="min-h-screen bg-gradient-to-br from-slate-900 to-slate-800 text-white">
      <header className="border-b border-slate-700 bg-slate-900/50 backdrop-blur">
        <div className="max-w-7xl mx-auto px-6 py-4">
          <h1 className="text-3xl font-bold">AI Firewall</h1>
          <p className="text-slate-400">DoD Technology Program PoC</p>
        </div>
      </header>

      <main className="max-w-7xl mx-auto px-6 py-8">
        <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
          {/* System Status Card */}
          <div className="bg-slate-800 rounded-lg border border-slate-700 p-6">
            <h2 className="text-xl font-semibold mb-4">System Status</h2>

            {loading && <p className="text-slate-400">Loading...</p>}

            {error && (
              <div className="bg-red-900/30 text-red-200 p-3 rounded">
                {error}
              </div>
            )}

            {health && (
              <div className="space-y-3">
                <div className="flex justify-between">
                  <span className="text-slate-400">Status:</span>
                  <span className={health.status === 'healthy' ? 'text-green-400' : 'text-red-400'}>
                    {health.status.toUpperCase()}
                  </span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-400">Version:</span>
                  <span>{health.version}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-400">Updated:</span>
                  <span className="text-sm">{new Date(health.timestamp).toLocaleTimeString()}</span>
                </div>
              </div>
            )}
          </div>

          {/* GPU Status Card */}
          <div className="bg-slate-800 rounded-lg border border-slate-700 p-6">
            <h2 className="text-xl font-semibold mb-4">GPU Status</h2>

            {health?.gpu_status && (
              <div className="space-y-3">
                <div className="flex justify-between">
                  <span className="text-slate-400">CUDA Available:</span>
                  <span className={health.gpu_status.cuda_available ? 'text-green-400' : 'text-yellow-400'}>
                    {health.gpu_status.cuda_available ? 'Yes' : 'No (CPU mode)'}
                  </span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-400">GPU Count:</span>
                  <span>{health.gpu_status.device_count}</span>
                </div>
                {health.gpu_status.devices && health.gpu_status.devices.length > 0 && (
                  <div>
                    <span className="text-slate-400">Devices:</span>
                    <ul className="mt-2 space-y-1">
                      {health.gpu_status.devices.map((device, idx) => (
                        <li key={idx} className="text-sm text-slate-300 ml-4">
                          • {device}
                        </li>
                      ))}
                    </ul>
                  </div>
                )}
              </div>
            )}
          </div>
        </div>

        {/* API Documentation Link */}
        <div className="mt-8 bg-slate-800 rounded-lg border border-slate-700 p-6">
          <h2 className="text-xl font-semibold mb-4">Documentation</h2>
          <p className="text-slate-400 mb-4">
            API documentation is available at:
          </p>
          <a
            href="http://localhost:8000/docs"
            target="_blank"
            rel="noopener noreferrer"
            className="inline-block bg-blue-600 hover:bg-blue-700 text-white px-4 py-2 rounded font-semibold"
          >
            OpenAPI / Swagger Docs →
          </a>
        </div>
      </main>
    </div>
  );
}

export default App;
