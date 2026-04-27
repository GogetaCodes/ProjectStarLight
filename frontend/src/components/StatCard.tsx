import React from 'react';

interface StatCardProps {
  title: string;
  value: string | number;
  subtitle?: string;
  icon: React.ReactNode;
  trend?: 'up' | 'down' | 'neutral';
  color?: 'cyan' | 'emerald' | 'amber' | 'red' | 'rose' | 'purple';
}

const colorMap = {
  cyan: 'from-cyan-500/20 to-cyan-500/5 border-cyan-500/30',
  emerald: 'from-emerald-500/20 to-emerald-500/5 border-emerald-500/30',
  amber: 'from-amber-500/20 to-amber-500/5 border-amber-500/30',
  red: 'from-red-500/20 to-red-500/5 border-red-500/30',
  rose: 'from-rose-500/20 to-rose-500/5 border-rose-500/30',
  purple: 'from-purple-500/20 to-purple-500/5 border-purple-500/30',
};

const iconColorMap = {
  cyan: 'text-cyan-400',
  emerald: 'text-emerald-400',
  amber: 'text-amber-400',
  red: 'text-red-400',
  rose: 'text-rose-400',
  purple: 'text-purple-400',
};

const StatCard: React.FC<StatCardProps> = ({ title, value, subtitle, icon, color = 'cyan' }) => (
  <div
    className={`bg-gradient-to-br ${colorMap[color]} border rounded-xl p-5 transition-transform hover:scale-[1.02]`}
  >
    <div className="flex items-start justify-between">
      <div>
        <p className="text-xs font-medium text-slate-400 uppercase tracking-wider">{title}</p>
        <p className="text-2xl font-bold text-white mt-1">{value}</p>
        {subtitle && <p className="text-xs text-slate-500 mt-1">{subtitle}</p>}
      </div>
      <div className={`${iconColorMap[color]} opacity-80`}>{icon}</div>
    </div>
  </div>
);

export default StatCard;
