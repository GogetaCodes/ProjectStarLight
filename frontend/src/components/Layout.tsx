import React from 'react';
import { NavLink, useLocation } from 'react-router-dom';
import {
  LayoutDashboard,
  Activity,
  ShieldAlert,
  Brain,
  Search,
  FileText,
  Settings,
  Shield,
  Boxes,
  Globe,
  FlaskConical,
  KeyRound,
} from 'lucide-react';

const NAV_ITEMS = [
  { to: '/', icon: LayoutDashboard, label: 'Dashboard' },
  { to: '/traffic', icon: Activity, label: 'Traffic' },
  { to: '/threats', icon: ShieldAlert, label: 'Threats' },
  { to: '/models', icon: Brain, label: 'ML Models' },
  { to: '/explain', icon: Search, label: 'Explainability' },
  { to: '/signatures', icon: FileText, label: 'Signatures' },
  { to: '/embeddings', icon: Boxes, label: 'Embedding Projector' },
  { to: '/threat-intel', icon: Globe, label: 'Threat Intel' },
  { to: '/score', icon: FlaskConical, label: 'Flow Scoring' },
  { to: '/settings', icon: Settings, label: 'Settings' },
];

interface LayoutProps {
  children: React.ReactNode;
  health: { status: string; version: string } | null;
}

const Layout: React.FC<LayoutProps> = ({ children, health }) => {
  const location = useLocation();

  // Global API-key banner.
  // BF2 / PF-4: the operator supplies the key via the Settings page and it
  // lives in localStorage only (never shipped in the bundle). Without it
  // every backend call comes back as a cryptic 401 "Missing X-API-Key
  // header". Surface the missing-key state once, globally, with a direct
  // CTA to Settings so the operator sees the fix instead of guessing.
  const [hasApiKey, setHasApiKey] = React.useState<boolean>(
    () => !!localStorage.getItem('apiKey')
  );
  React.useEffect(() => {
    const refresh = () => setHasApiKey(!!localStorage.getItem('apiKey'));
    // `storage` fires on changes from OTHER tabs; the custom
    // `outside:apikey-changed` event is dispatched from SettingsPage on save
    // so the banner updates instantly in the same tab too.
    window.addEventListener('storage', refresh);
    window.addEventListener('outside:apikey-changed', refresh);
    return () => {
      window.removeEventListener('storage', refresh);
      window.removeEventListener('outside:apikey-changed', refresh);
    };
  }, []);

  const onSettingsPage = location.pathname.startsWith('/settings');

  return (
    <div className="flex h-screen bg-slate-950 text-slate-200 overflow-hidden">
      {/* Sidebar */}
      <aside className="w-60 flex-shrink-0 bg-slate-900 border-r border-slate-800 flex flex-col">
        {/* Brand */}
        <div className="px-5 py-5 flex items-center gap-3 border-b border-slate-800">
          <Shield className="w-8 h-8 text-cyan-400" />
          <div>
            <h1 className="text-lg font-bold text-white tracking-tight">Outside</h1>
            <p className="text-[10px] text-slate-500 uppercase tracking-widest">DoD PoC</p>
          </div>
        </div>

        {/* Navigation */}
        <nav className="flex-1 py-4 px-3 space-y-1 overflow-y-auto">
          {NAV_ITEMS.map(({ to, icon: Icon, label }) => {
            const active = to === '/' ? location.pathname === '/' : location.pathname.startsWith(to);
            return (
              <NavLink
                key={to}
                to={to}
                className={`flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm font-medium transition-colors ${
                  active
                    ? 'bg-cyan-500/10 text-cyan-400'
                    : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800'
                }`}
              >
                <Icon className="w-4.5 h-4.5" />
                {label}
              </NavLink>
            );
          })}
        </nav>

        {/* Status footer */}
        <div className="px-4 py-3 border-t border-slate-800 text-xs">
          <div className="flex items-center gap-2">
            <span
              className={`w-2 h-2 rounded-full ${
                health?.status === 'healthy' ? 'bg-emerald-400 animate-pulse' : 'bg-red-400'
              }`}
            />
            <span className="text-slate-500">
              {health?.status === 'healthy' ? 'System Online' : 'Offline'}
            </span>
          </div>
          {health?.version && (
            <p className="text-slate-600 mt-1">{health.version}</p>
          )}
        </div>
      </aside>

      {/* Main content */}
      <main className="flex-1 overflow-y-auto">
        <div className="p-6 max-w-[1600px] mx-auto space-y-4">
          {!hasApiKey && !onSettingsPage && (
            <div
              role="alert"
              className="flex items-center gap-3 bg-amber-500/10 border border-amber-500/30 rounded-lg px-4 py-3 text-sm"
            >
              <KeyRound className="w-4 h-4 text-amber-400 flex-shrink-0" />
              <div className="flex-1 text-amber-200">
                <span className="font-medium">API key not configured.</span>{' '}
                Backend requests will be rejected with
                <code className="mx-1 px-1 py-0.5 bg-amber-500/10 rounded text-amber-300">
                  401 Missing X-API-Key header
                </code>
                until you set it.
              </div>
              <NavLink
                to="/settings"
                className="px-3 py-1.5 rounded-md bg-amber-500/20 border border-amber-500/40 text-amber-100 text-xs font-medium hover:bg-amber-500/30"
              >
                Open Settings
              </NavLink>
            </div>
          )}
          {children}
        </div>
      </main>
    </div>
  );
};

export default Layout;
