import React from 'react';

export default function AegisLogo({ size = 26 }) {
  return (
    <svg width={size} height={size} viewBox="0 0 32 32" fill="none" aria-hidden="true">
      <defs>
        <linearGradient id="aegisCyan" x1="0" y1="0" x2="32" y2="32" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#5ffbf1" />
          <stop offset="100%" stopColor="#0ea5e9" />
        </linearGradient>
      </defs>
      <rect x="4" y="4" width="7" height="7" rx="2" fill="url(#aegisCyan)" />
      <rect x="13" y="4" width="6" height="6" rx="1.8" fill="#22e6f5" opacity="0.65" />
      <rect x="21" y="4" width="7" height="7" rx="2" fill="url(#aegisCyan)" />
      <rect x="12.5" y="12.5" width="7" height="7" rx="2" fill="#7ffdf4" />
      <rect x="4" y="21" width="7" height="7" rx="2" fill="url(#aegisCyan)" />
      <rect x="13" y="22" width="6" height="6" rx="1.8" fill="#22e6f5" opacity="0.65" />
      <rect x="21" y="21" width="7" height="7" rx="2" fill="url(#aegisCyan)" />
    </svg>
  );
}
