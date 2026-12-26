import React from "react";

interface VaultCrystalEmblemProps {
  size?: number;
  className?: string;
}

/**
 * Character-free anime-styled glowing crystal padlock-shield emblem.
 * Crisp vector art matching the bright sunlit sky, indigo, and sakura palette.
 */
export const VaultCrystalEmblem: React.FC<VaultCrystalEmblemProps> = ({
  size = 180,
  className,
}) => (
  <svg
    width={size}
    height={size}
    viewBox="0 0 220 220"
    fill="none"
    xmlns="http://www.w3.org/2000/svg"
    className={className}
    aria-label="Vaultify crystal shield emblem"
    role="img"
  >
    <defs>
      <radialGradient id="vg-halo" cx="50%" cy="50%" r="50%">
        <stop offset="0%" stopColor="#a5b4fc" stopOpacity="0.65" />
        <stop offset="55%" stopColor="#f9a8d4" stopOpacity="0.28" />
        <stop offset="100%" stopColor="#ffffff" stopOpacity="0" />
      </radialGradient>
      <linearGradient id="vg-shield" x1="40" y1="36" x2="180" y2="190" gradientUnits="userSpaceOnUse">
        <stop offset="0%" stopColor="#ffffff" stopOpacity="0.96" />
        <stop offset="42%" stopColor="#dbeafe" stopOpacity="0.92" />
        <stop offset="76%" stopColor="#e0e7ff" stopOpacity="0.92" />
        <stop offset="100%" stopColor="#fce7f3" stopOpacity="0.94" />
      </linearGradient>
      <linearGradient id="vg-stroke" x1="45" y1="32" x2="175" y2="188" gradientUnits="userSpaceOnUse">
        <stop offset="0%" stopColor="#6366f1" />
        <stop offset="55%" stopColor="#8b5cf6" />
        <stop offset="100%" stopColor="#ec4899" />
      </linearGradient>
      <linearGradient id="vg-lock" x1="88" y1="88" x2="132" y2="148" gradientUnits="userSpaceOnUse">
        <stop offset="0%" stopColor="#4f46e5" />
        <stop offset="58%" stopColor="#7c3aed" />
        <stop offset="100%" stopColor="#db2777" />
      </linearGradient>
      <linearGradient id="vg-facet" x1="110" y1="42" x2="165" y2="142" gradientUnits="userSpaceOnUse">
        <stop offset="0%" stopColor="#ffffff" stopOpacity="0.9" />
        <stop offset="100%" stopColor="#c7d2fe" stopOpacity="0.22" />
      </linearGradient>
      <filter id="vg-glow" x="-20%" y="-20%" width="140%" height="140%">
        <feDropShadow dx="0" dy="10" stdDeviation="12" floodColor="#6366f1" floodOpacity="0.26" />
      </filter>
    </defs>

    {/* Ambient pastel aura */}
    <circle cx="110" cy="110" r="102" fill="url(#vg-halo)" />

    {/* Concentric translucent security rings */}
    <circle
      cx="110"
      cy="110"
      r="88"
      stroke="#ffffff"
      strokeOpacity="0.85"
      strokeWidth="1.5"
      strokeDasharray="6 6"
    />
    <circle
      cx="110"
      cy="110"
      r="74"
      stroke="url(#vg-stroke)"
      strokeOpacity="0.28"
      strokeWidth="1.5"
    />

    {/* Floating crystal sparkles */}
    <path
      d="M44 68L47 75L54 78L47 81L44 88L41 81L34 78L41 75L44 68Z"
      fill="#ffffff"
      opacity="0.95"
    />
    <path
      d="M178 58L180.5 64L186.5 66.5L180.5 69L178 75L175.5 69L169.5 66.5L175.5 64L178 58Z"
      fill="#f9a8d4"
      opacity="0.92"
    />
    <path
      d="M172 152L174 157L179 159L174 161L172 166L170 161L165 159L170 157L172 152Z"
      fill="#a5b4fc"
      opacity="0.95"
    />
    <circle cx="52" cy="156" r="3.5" fill="#fbcfe8" />
    <circle cx="164" cy="44" r="2.5" fill="#ffffff" />

    {/* Main crystal shield */}
    <g filter="url(#vg-glow)">
      <path
        d="M110 34L168 57V109C168 148 142 174 110 188C78 174 52 148 52 109V57L110 34Z"
        fill="url(#vg-shield)"
        stroke="url(#vg-stroke)"
        strokeWidth="3.5"
        strokeLinejoin="round"
      />
      {/* Inner faceted anime glass sheen */}
      <path
        d="M110 44L158 63V108C158 140 137 162 110 175V44Z"
        fill="url(#vg-facet)"
      />
      <path
        d="M110 44L62 63V108C62 140 83 162 110 175"
        stroke="#ffffff"
        strokeOpacity="0.85"
        strokeWidth="2"
        strokeLinecap="round"
      />

      {/* Padlock shackle */}
      <path
        d="M91 102V89C91 78.5 99.5 70 110 70C120.5 70 129 78.5 129 89V102"
        stroke="url(#vg-lock)"
        strokeWidth="8.5"
        strokeLinecap="round"
      />
      {/* Padlock body */}
      <rect
        x="82"
        y="99"
        width="56"
        height="45"
        rx="12"
        fill="url(#vg-lock)"
      />
      {/* Glass top shine on padlock */}
      <rect x="89" y="105" width="42" height="7" rx="3.5" fill="#ffffff" opacity="0.28" />
      {/* Glowing keyhole */}
      <circle cx="110" cy="118" r="6.5" fill="#ffffff" />
      <path d="M107.2 121L105.5 133H114.5L112.8 121H107.2Z" fill="#ffffff" />
    </g>
  </svg>
);
