import React from 'react';

interface ThreatGaugeProps {
  score: number; // 0-1
  size?: number;
}

const ThreatGauge: React.FC<ThreatGaugeProps> = ({ score, size = 180 }) => {
  const radius = (size - 20) / 2;
  const circumference = Math.PI * radius; // semi-circle
  const offset = circumference - score * circumference;

  const color =
    score < 0.3 ? '#10b981' : score < 0.6 ? '#f59e0b' : score < 0.8 ? '#f97316' : '#ef4444';

  const label =
    score < 0.3 ? 'LOW' : score < 0.6 ? 'MODERATE' : score < 0.8 ? 'HIGH' : 'CRITICAL';

  return (
    <div className="flex flex-col items-center">
      <svg width={size} height={size / 2 + 20} viewBox={`0 0 ${size} ${size / 2 + 20}`}>
        {/* Background arc */}
        <path
          d={`M 10,${size / 2 + 10} A ${radius},${radius} 0 0 1 ${size - 10},${size / 2 + 10}`}
          fill="none"
          stroke="#1e293b"
          strokeWidth="12"
          strokeLinecap="round"
        />
        {/* Foreground arc */}
        <path
          d={`M 10,${size / 2 + 10} A ${radius},${radius} 0 0 1 ${size - 10},${size / 2 + 10}`}
          fill="none"
          stroke={color}
          strokeWidth="12"
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={offset}
          className="transition-all duration-1000"
        />
        {/* Score text */}
        <text
          x={size / 2}
          y={size / 2 - 5}
          textAnchor="middle"
          className="fill-white text-3xl font-bold"
          style={{ fontSize: '28px' }}
        >
          {(score * 100).toFixed(0)}
        </text>
        <text
          x={size / 2}
          y={size / 2 + 18}
          textAnchor="middle"
          className="fill-slate-400"
          style={{ fontSize: '11px', letterSpacing: '2px' }}
        >
          {label}
        </text>
      </svg>
    </div>
  );
};

export default ThreatGauge;
